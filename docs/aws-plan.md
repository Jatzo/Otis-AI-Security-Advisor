# Plan: run Otis on AWS, as a way to learn AWS

Status: draft 2, revised after a review, with the infrastructure tool decided (CDK in Python). Nothing is built. Written 15 December 2026.

## In short
I want to put the question handler (`advisor.web.ask.handle`) on AWS, one small service at a time, so that each step teaches one thing and costs close to nothing. The AWS side is the point. Otis stays as it is: the system code under `src/advisor/generation`, `src/advisor/retrieval` and `eval/task.md` is frozen and I do not touch it. New code goes in new files.

This reopens something [ADR 0014](adr/0014-close-the-project-as-a-portfolio-piece-and-record-where-it-misses-the-bar.md) dropped ("a deployed demo link"). It is a learning exercise, and it will get its own ADR. The README keeps saying "not deployed" until the day it is true.

## What the handler needs, and what that means on AWS
- **It takes everything as arguments.** `handle(deps, peer, forwarded_for, body)` returns a status and a dict. It needs an adapter from an AWS event: decode the body when the event says it is base64, take the address, call `handle`, return the status and JSON.
- **The caps live in memory.** On Lambda there can be many copies and each starts empty, so the caps would mean nothing. `handle` calls `limiter.allow(address, now)` once, then `spend.reserve(worst, now)` and `spend.settle(worst, actual, now)`. `Deps` takes any object with those methods, so `ask.py` does not change. That is two classes, a limiter and a spend cap, not one. `build_deps()` takes no limiter or spend argument, so the adapter builds the deps and then swaps them in with `dataclasses.replace(deps, limiter=..., spend=...)`. `service.py` stays as it is.
- **The DynamoDB versions are not copies of the in-memory ones.**
  - The in-memory limiter is a sliding window (5 a minute, 60 a day). The DynamoDB one would be fixed-window counters, so its behaviour changes and it gets its own tests, not the old ones.
  - A DynamoDB condition cannot add numbers, so "spent + worst is at most the cap" is written as "spent is at most cap minus worst", with the subtraction done in Python. The row is keyed by day number.
  - The in-memory spend cap ignores a request whose clock is older than the newest it has seen. The new class has to decide what to do about that, and say so.
- **The store is a 2.9 MB read-only SQLite file** and ships inside the package.
- **The keyword index is built at start-up** from 1,174 units in an in-memory SQLite FTS5 table. On Lambda that is the cold start.
- **`numpy` is needed.** `retrieval/pipeline.py` imports `dense.py`, which imports `numpy` at module level, and both are frozen. The package carries `numpy` (about 30 MB, well inside the 250 MB limit) and the Linux build of `pydantic-core` that `anthropic` needs.
- **The model key.** `answer.read_key()` falls back to a `.env` file under the repository root. The package must never contain one (see packaging below).
- **The real cost is a paid call.** One request reserves up to about $0.50 (3 attempts at about $0.18 each) before it runs, against a $3 a day cap.

## The shape I would build
- **Live page:** the page in `src/advisor/web/page/` (the one that calls `/ask`), on S3 behind CloudFront. Not the replay page, which only replays 40 saved answers. The security headers from `headers.py` go on through a CloudFront response headers policy.
- **API:** one Lambda function (Python 3.12) with a Function URL set to `AWS_IAM`, reached only through CloudFront with origin access control. It is never left open to the public, from the first step it is created.
- **State:** one DynamoDB on-demand table for the counters and the day's spend, with TTL so old rows go.
- **Secret:** the Anthropic key as an SSM SecureString, fetched by the function at start-up with `boto3` and passed to the client. It is never in the function's environment variables, where it would show in the console and the template.
- **Watching:** CloudWatch logs (counts, status and cost per request, never the question), one alarm, and an AWS Budget. `ask.py` calls `log.exception`, so the adapter sets the log level or a filter to keep stack traces out of CloudWatch.
- **Infrastructure code:** AWS CDK in Python, in an `infra/` folder.
- **Repository effects, stated plainly.** The adapter and the DynamoDB classes need `boto3`, so `boto3` goes in a dependency group and `uv.lock` changes. CI runs `ruff` over the whole repository, so `infra/` follows the same rules or is excluded on purpose. `cdk.out/` and `cdk.context.json` go in `.gitignore` before the first `cdk synth`. The AWS account number is read from `CDK_DEFAULT_ACCOUNT` and never written into a file.

## Packaging (a place where a mistake would leak the key)
- The code finds `eval/task.md` and `data/advisor.db` relative to the package folder (`parents[3]`), and that code is frozen. So the Lambda asset keeps the repository layout: `src/`, `eval/task.md` and `data/advisor.db`.
- The asset is built from an allowlist of exactly those paths. It is never "the repository root", because that would bundle `.env`, and anyone allowed to read the function could download the key.
- The start-up check hashes the system prompt against the one in the tag, so a bad package fails loudly. (Not built yet.)
- `scripts/build_lambda_package.py` does the packaging for the by-hand steps. A secret-looking name or a link under `src/advisor` stops the build, and the dependencies are not scanned for names, because certifi ships `cacert.pem` and anthropic has modules called `credentials`.
- The dependencies are exactly the runtime closure in `uv.lock` for Linux and Python 3.12 (19 packages today), installed with `--no-deps`, so the zip matches what CI tests. pip is told both `manylinux_2_28_x86_64` and `manylinux2014_x86_64`, because numpy's wheel carries the first and most others the second. It needs a Python that has pip: the project's own `.venv` has none.
- CDK's Docker bundling replaces this script in step 3 (Docker Desktop on Windows). The architecture is chosen on purpose, not by default.

## Steps, smallest first
Each step ends in something I can see working, and has a way to tear it down. The brakes come before the money.

0. **Account safety (you, no code).** MFA, no daily use of the root user, an IAM Identity Center or admin user with `aws configure sso`, a low budget alert, one region (eu-west-2, London). Check the account's Lambda concurrency quota, because a new account may be limited to 10, and then AWS will not let me reserve any (it keeps 10 unreserved).
1. **By hand in the console.** A hello-world Lambda, then delete it, to see what the console shows before CDK hides it.
2. **Retrieval only, no model. Built and tested locally, not yet deployed.** An adapter and a `/search` route that returns the top 10 record IDs. It uses the real store and index and calls no model. The function is created with `AWS_IAM` and invoked with a signed request from the CLI, so there is no open URL. It answers the unknowns below. Delete it at the end of each session.
3. **Everything in CDK.** The step 2 function, the live page on S3, and CloudFront with origin access control. `cdk bootstrap` once (it leaves a bucket and roles behind after `cdk destroy`; the teardown notes say so). Buckets, the table and log groups are set to be removed on destroy, and logs get a retention period.
4. **Shared limits in DynamoDB.** The limiter and the spend cap, tested with a fake table and then a real one, including many requests at once to show the cap holds.
5. **The brakes.** Reserved concurrency of 2, a one-command kill switch (reserved concurrency 0), an AWS Budget alert, and a very small spend cap (about $0.10) to start with.
6. **The model.** The key in SSM, fetched with `boto3`. The Lambda timeout is set to match the longest call a request can make (about 190 seconds: three attempts of up to 60 seconds, plus back-off). CloudFront gives up on its origin after 30 seconds by default (60 at most without asking for more), and the visitor gets a 504 while the function keeps running and paying. I decide that on purpose (ask for a higher limit or accept and document the 504) and test it with one slow question. Verify first how a POST through origin access control is signed: the browser may need to send a hash of the body, and if so the page's `fetch` changes, or I lock the function with a secret header that CloudFront adds and the adapter checks.
7. **Check the doors.** Try the limits against the real address: the per-address limit, the daily cap, an oversize body, an off-topic question. Forward `CloudFront-Viewer-Address` to the origin, which a visitor cannot forge, and set `trusted_hops` from what the request really holds. Turn caching off for `/ask`.
8. **Optional: deploy from GitHub Actions.** An IAM role that GitHub assumes by OIDC, limited to this repository and the `main` branch. The store is gitignored and a runner has none, so either deploy only from my machine or keep the store in a private S3 bucket that the role can read.
9. **Write-up.** ADR 0020 (what I built, and what I did not choose: container image, API Gateway, Fargate, Terraform), the README status table, real cost figures, and the teardown command.

## What I would not do
- No WAF (a monthly charge that would dwarf everything else), no custom domain, no VPC, no NAT gateway, no multi-region.
- No change to the frozen system code, the tags, or the eval.
- No account ID, ARN, key or `cdk.context.json` in the repository. It is public.
- I do not use your AWS credentials and I do not run `cdk deploy`. I prepare the code and the exact commands, and you run them. For the key I give you a command that reads the value from a prompt, not one with the key typed in it, because PowerShell keeps typed commands in its history.

## What it costs
- **AWS:** Lambda, DynamoDB on-demand, S3, CloudFront, SSM standard parameters and the first Budgets are free or pennies at this traffic. Check your own account's plan, because the free tier rules differ by account age. Docker Desktop is free for personal use.
- **Anthropic:** you need a working key and credit, and the console spend limit is set per workspace, so the demo gets its own workspace and key. The key in `.env` returned a 401 on 6 December 2026. Steps 0 to 5 need no key.

## Things I do not know yet
1. Whether the Lambda Python runtime's SQLite has FTS5. Step 2 tests it. If not, the package carries its own build.
2. How long the cold start is with the index build, and how big the package is with `numpy`. Step 2 measures both.
3. How a POST through origin access control to a Function URL is signed, and the current CloudFront timeout limits. I have not checked the current AWS pages for these two and will read them before step 6.
4. How many proxy hops sit between a visitor and the function.
5. Whether `queryStringParameters` arrives URL-decoded. On the first signed call I send `q=a%20b+c` and look at what the handler sees. If it arrives raw, the adapter parses `rawQueryString` instead.
6. If the index fails to build on Lambda, the frozen `build_retrieve` leaves one idle thread behind for each retry. Lambda recycles the instance, so I note it and do not change frozen code.

## Decisions I need from you
1. **Infrastructure tool.** Decided on 15 December 2026: CDK in Python. One language, and you see the CloudFormation it makes.
2. **Public or private.** Private (only you can reach it) until step 7 has been checked.
3. **Budget.** What monthly figure for AWS and for the Anthropic key.
4. **What you want to learn.** If you are working to a certification, say which, and I will swap steps in or out to match.
5. **Whether to fund the key now.** Steps 0 to 5 can go ahead without it.
