// Shows the saved answers in data.json, and the live search over corpus.json. Every piece of text
// goes in with textContent, every class comes from the fixed tables below and never from the
// data, and the only links are built here from an advisory or CVE ID, to two fixed addresses. A
// record's own address field is never read. Nothing is ever set as HTML, and what a visitor types
// is never put on the page as anything but text.
(function () {
  "use strict";

  var ID = /^(GHSA(-[0-9a-z]{4}){3}|CVE-\d{4}-\d{4,})$/;
  var QUESTION_ID = /^[a-z]{2}-\d{3}$/;
  var SHOWN = 10;
  var EXCERPT = 240;
  var SEARCH_HASH = "#search=";
  // The records the saved answers were made on, and the only ones a saved question's own search may
  // use. The picker holds one file name per snapshot, and a name is only fetched if it has this shape.
  var SAVED_CORPUS = "corpus.json";
  var CORPUS_FILE = /^corpus(-\d{4}-\d{2}-\d{2})?\.json$/;
  var OFF_TOPIC = "This search covers 18 open-source packages and advisory or CVE IDs. " +
    "Name one of them, for example django 3.0.4.";
  var LOAD_FAILED = "The records could not be loaded. Serve this folder with " +
    "python -m http.server and open it from there.";
  var NO_SEARCH = "The search could not start on this page.";
  var RENDER_FAILED = "The results could not be shown.";
  var PRINTS_AS_ZERO = 0.005; // a score below this shows as 0.00, to the two places the page prints
  var ZERO_NOTE = " Records scored 0.00 match only words found in most records, so their order is " +
    "a tie-break and not relevance.";
  var BASES = {
    ghsa: "https://github.com/advisories/",
    cve: "https://nvd.nist.gov/vuln/detail/"
  };
  var SOURCES = { ghsa: "GitHub advisory", nvd: "NVD record", kev: "CISA KEV entry" };
  var TYPES = {
    lookup: "Look up", version: "Version", multihop: "Several records",
    disagree: "Sources disagree", abstain: "Should decline"
  };
  var CHECKS = {
    passed: "Passed", repaired: "Passed after cutting an ID", abstained: "The model declined",
    refused: "Refused", parse_failure: "Reply not readable", stopped: "Reply stopped early"
  };
  var CLAIMS = {
    passed: ["Passed", "right"], failed: ["Failed", "wrong"], unverifiable: ["Cannot check", "neutral"]
  };

  function element(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function own(table, key) {
    return typeof key === "string" && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : null;
  }

  function linkFor(id) {
    if (typeof id !== "string" || !ID.test(id)) return null;
    var link = element("a", id);
    link.href = (id.indexOf("GHSA-") === 0 ? BASES.ghsa : BASES.cve) + id;
    link.rel = "noopener noreferrer";
    link.target = "_blank";
    return link;
  }

  function badge(label, kind) {
    return element("span", label, "badge " + kind);
  }

  function outcomeBadge(entry) {
    var outcome = entry && entry.outcome;
    var said = entry && entry.declined ? ": declined" : "";
    if (outcome === "correct") return badge("Right" + said, "right");
    if (outcome === "wrong") return badge("Wrong" + said, "wrong");
    return badge("Not scored", "neutral");
  }

  function renderView(parent, view) {
    var box = element("div", null, "answer");
    if (!view || typeof view !== "object") return box;
    var heading = view.state === "answer" ? "Otis answered"
      : view.state === "declined" ? "Otis did not answer" : "Problem";
    box.appendChild(element("h4", heading));
    if (view.verdict === "yes" || view.verdict === "no") {
      box.appendChild(element("p", view.verdict === "yes" ? "Yes." : "No.", "verdict"));
    }
    if (view.value) box.appendChild(element("p", view.value, "value"));
    if (view.explanation) box.appendChild(element("p", view.explanation, "explanation"));
    if (view.sources_differ && view.scores) {
      box.appendChild(element("p", "GitHub and NVD differ. GitHub: " + (view.scores.github || "none") +
        ". NVD: " + (view.scores.nvd || "none") + ".", "differ"));
    }
    if (Array.isArray(view.ids) && view.ids.length) {
      var list = element("ul", null, "records");
      view.ids.forEach(function (id) {
        var item = element("li");
        item.appendChild(linkFor(id) || element("span", id));
        list.appendChild(item);
      });
      box.appendChild(list);
    }
    parent.appendChild(box);
  }

  function renderClaims(parent, claims) {
    if (!Array.isArray(claims) || !claims.length) return;
    var list = element("ul", null, "claims");
    claims.forEach(function (claim) {
      var item = element("li");
      var found = own(CLAIMS, claim && claim.status) || ["Unknown", "neutral"];
      item.appendChild(badge(found[0], found[1]));
      item.appendChild(element("span", " " + ((claim && claim.claim) || ""), "claim"));
      if (claim && claim.reason) item.appendChild(element("p", claim.reason, "reason"));
      list.appendChild(item);
    });
    parent.appendChild(element("h5", "Each claim, checked against the records"));
    parent.appendChild(list);
  }

  function renderChecked(parent, title, entry, note) {
    var section = element("section", null, "result");
    var head = element("div", null, "result-head");
    head.appendChild(element("h3", title));
    head.appendChild(outcomeBadge(entry));
    section.appendChild(head);
    if (note) {
      section.appendChild(element("p", note, "same"));
    } else {
      renderView(section, entry.view);
      if (entry.verdict != null) {
        var line = "Checker: " + (own(CHECKS, entry.verdict) || "Unknown");
        if (typeof entry.rule === "number") line += " at rule " + entry.rule;
        section.appendChild(element("p", line, "check"));
      }
      if (Array.isArray(entry.reasons)) {
        entry.reasons.forEach(function (reason) { section.appendChild(element("p", reason, "reason")); });
      }
      renderClaims(section, entry.claims);
    }
    parent.appendChild(section);
  }

  function sameResult(a, b) {
    return JSON.stringify([a.verdict, a.rule, a.view]) === JSON.stringify([b.verdict, b.rule, b.view]);
  }

  // A unit ID is "ghsa:GHSA-...", "nvd:CVE-..." or "kev:CVE-...". The link is built from the part
  // after the colon, and only if that part is an advisory or CVE ID.
  function bareId(unit) {
    if (typeof unit !== "string") return "";
    var colon = unit.indexOf(":");
    return colon === -1 ? unit : unit.slice(colon + 1);
  }

  function excerptOf(text) {
    var flat = String(text === undefined || text === null ? "" : text).replace(/\s+/g, " ").trim();
    if (flat.length <= EXCERPT) return flat;
    var cut = flat.slice(0, EXCERPT).replace(/[\uD800-\uDBFF]$/, "");
    var space = cut.lastIndexOf(" ");
    return (space > EXCERPT / 2 ? cut.slice(0, space) : cut) + "...";
  }

  // Lists what a dev question needs that is not among the results, or says there is nothing to
  // find (a question the system should decline).
  function renderNeeded(parent, entries, needed, declines) {
    if (!needed.length) {
      parent.appendChild(element("p", "No record answers this question, so Otis should decline it.",
        "needed-note"));
      return;
    }
    if (declines) {
      parent.appendChild(element("p", "These records are about the question, but none of them " +
        "answers it, so Otis should decline it.", "needed-note"));
      return;
    }
    var absent = needed.filter(function (unit) {
      return !entries.some(function (entry) { return entry && entry.unit === unit; });
    });
    if (!absent.length) {
      parent.appendChild(element("p", "Every record this question needs is in the top " + SHOWN + ".",
        "needed-note"));
      return;
    }
    parent.appendChild(element("p", "Needed, but not in the top " + SHOWN + ":", "needed-note"));
    var list = element("ul", null, "missing");
    absent.forEach(function (unit) {
      var item = element("li");
      item.appendChild(linkFor(bareId(unit)) || element("span", bareId(unit)));
      list.appendChild(item);
    });
    parent.appendChild(list);
  }

  // entries: [{unit, source, header, excerpt, score}], best first. needed: the unit IDs a dev
  // question rests on, or null for a query that is not one of the 40 dev questions. declines: the
  // question is one Otis should decline, so those records are related to it and answer nothing.
  function renderResults(parent, entries, needed, declines) {
    parent.replaceChildren();
    var found = Array.isArray(entries) ? entries : [];
    var list = element("ol", null, "hits");
    found.forEach(function (entry) {
      if (!entry || typeof entry !== "object") return;
      var card = recordItem(bareId(entry.unit), entry.source, entry.header, entry.excerpt);
      if (Array.isArray(needed) && needed.indexOf(entry.unit) !== -1) {
        card.top.appendChild(element("span", " "));
        card.top.appendChild(declines ? badge("Related", "neutral") : badge("Needed", "right"));
      }
      if (typeof entry.score === "number" && isFinite(entry.score)) {
        card.top.appendChild(element("span", " score " + entry.score.toFixed(2), "score"));
      }
      list.appendChild(card.item);
    });
    parent.appendChild(list);
    if (Array.isArray(needed)) renderNeeded(parent, found, needed, declines);
  }

  // One record as a list item: the ID as a link when it is an advisory or CVE ID, the source from a
  // fixed table, the header and the excerpt. `top` is the first line, so a list can add to it.
  function recordItem(id, source, header, excerpt) {
    var item = element("li");
    var top = element("p", null, "record-top");
    top.appendChild(linkFor(id) || element("span", id));
    top.appendChild(element("span", " " + (own(SOURCES, source) || "Record"), "source"));
    item.appendChild(top);
    item.appendChild(element("p", header, "header"));
    item.appendChild(element("p", excerpt, "excerpt"));
    return { item: item, top: top };
  }

  function renderRecords(parent, question, records) {
    var shown = Array.isArray(question.shown) ? question.shown : [];
    parent.appendChild(element("h3", "The " + shown.length + " records Otis was shown"));
    var list = element("ul", null, "shown");
    shown.forEach(function (unitId) {
      var entry = records && Object.prototype.hasOwnProperty.call(records, unitId) ? records[unitId] : null;
      if (!entry) return;
      list.appendChild(recordItem(entry.id, entry.source, entry.header, entry.excerpt).item);
    });
    parent.appendChild(list);
  }

  // onSearch is given only when the page can search. The button hands the question to it.
  function renderQuestion(container, data, question, onSearch) {
    container.replaceChildren();
    if (!question || typeof question !== "object") return;
    var type = own(TYPES, question.type) || "Question";
    container.appendChild(element("p", question.id ? type + " · " + question.id : type, "kicker"));
    container.appendChild(element("h2", question.question));
    if (typeof onSearch === "function") {
      var tryIt = element("button", "Search the records with this question", "try");
      tryIt.type = "button";
      tryIt.addEventListener("click", function () { onSearch(question); });
      container.appendChild(tryIt);
    }
    if (!question.raw || !question.phase5 || !question.phase6) {
      container.appendChild(element("p", "This question has no saved replay data.", "same"));
      return;
    }
    var gold = element("p", null, "gold");
    gold.appendChild(element("strong", "Gold answer. "));
    gold.appendChild(element("span", question.gold && question.gold.text));
    container.appendChild(gold);
    if (question.gold && question.gold.derivation) {
      container.appendChild(element("p", question.gold.derivation, "derivation"));
    }
    var results = element("div", null, "results");
    renderChecked(results, "The model alone", { outcome: question.raw.outcome, declined: question.raw.declined,
      view: question.raw.view, verdict: null, rule: null, reasons: [], claims: [] }, null);
    renderChecked(results, "Checked, Phase 5 checker", question.phase5, null);
    var same = sameResult(question.phase5, question.phase6);
    renderChecked(results, "Checked, Phase 6 checker", question.phase6,
      same ? "Same result as the Phase 5 checker." : null);
    container.appendChild(results);
    renderRecords(container, question, data.records);
    var cost = typeof question.cost_usd === "number" ? "$" + question.cost_usd.toFixed(3) : "unknown";
    var seconds = typeof question.latency_s === "number" ? question.latency_s.toFixed(1) + " s" : "unknown";
    container.appendChild(element("p", "This reply cost " + cost + " and took " + seconds + ".", "cost"));
  }

  function renderSummary(container, meta) {
    container.replaceChildren();
    var rows = [["The model alone", "raw"], ["Checked, Phase 5 checker", "phase5"], ["Checked, Phase 6 checker", "phase6"]];
    rows.forEach(function (row) {
      var found = meta && meta.totals && meta.totals[row[1]];
      var box = element("div", null, "stat");
      box.appendChild(element("span", found ? found.correct + " of " + found.of : "n/a", "figure"));
      box.appendChild(element("span", row[0], "label"));
      container.appendChild(box);
    });
  }

  function short(hash) {
    return typeof hash === "string" ? hash.slice(0, 7) : "unknown";
  }

  function renderSystems(container, meta) {
    var systems = (meta && meta.systems) || {};
    container.textContent = "The replies were saved at commit " + short(meta && meta.run_commit) +
      ". The Phase 5 checker is the tag phase5-system-v1 (" + short(systems["phase5-system-v1"]) +
      "). The Phase 6 checker is the tag phase6-system-v1 (" + short(systems["phase6-system-v1"]) +
      "), run over the same saved replies with no new model call. Run " +
      ((meta && meta.run) || 1) + " of 3 is shown.";
  }

  function renderList(container, data, onPick) {
    container.replaceChildren();
    var buttons = {};
    data.questions.forEach(function (question) {
      var item = element("li");
      var button = element("button", null, "pick");
      button.type = "button";
      button.appendChild(element("span", question.id, "pick-id"));
      button.appendChild(element("span", question.question, "pick-text"));
      var marks = element("span", null, "pick-marks");
      ["phase5", "phase6"].forEach(function (key) {
        var mark = question[key] && question[key].outcome === "correct" ? "right"
          : question[key] && question[key].outcome === "wrong" ? "wrong" : "neutral";
        marks.appendChild(element("span", null, "dot " + mark));
      });
      button.appendChild(marks);
      button.addEventListener("click", function () { onPick(question); });
      buttons[question.id] = button;
      item.appendChild(button);
      container.appendChild(item);
    });
    return buttons;
  }

  // Marks the chosen question in the list, in light blue, and tells a screen reader which it is.
  function markSelected(buttons, id, bringIntoView) {
    Object.keys(buttons).forEach(function (key) {
      var chosen = key === id;
      buttons[key].classList.toggle("selected", chosen);
      buttons[key].ariaCurrent = chosen ? "true" : "false";
    });
    var list = buttons[id] && buttons[id].closest("ul");
    if (!bringIntoView || !list) return;
    var top = buttons[id].offsetTop;
    var hidden = top < list.scrollTop || top + buttons[id].offsetHeight > list.scrollTop + list.clientHeight;
    if (hidden) list.scrollTop = Math.max(0, top - list.clientHeight / 3);
  }

  // The query in an address like #search=django%203.0.4, or null when there is none or it cannot
  // be decoded (a stray % makes decodeURIComponent throw).
  function queryFromHash() {
    var hash = window.location.hash;
    if (hash.indexOf(SEARCH_HASH) !== 0) return null;
    try {
      return decodeURIComponent(hash.slice(SEARCH_HASH.length));
    } catch (error) {
      return null;
    }
  }

  // Writes the query into the address without adding a history entry. The address is only written
  // for a query that passed the gate, so encodeURIComponent never sees a lone surrogate. With no
  // query the address goes back to the question on show, if there is one.
  function writeHash(query, question) {
    var hash = "";
    if (query !== null) hash = SEARCH_HASH + encodeURIComponent(query);
    else if (question) hash = "#" + question;
    if (window.location.hash === hash) return;
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search + hash);
    } catch (error) {
      // Safari refuses after about 100 address changes in 30 seconds. The search carries on, and
      // the address is left as it was.
    }
  }

  // The search box and the results. It does not wait for the saved answers: the corpus is fetched
  // on the first query, or on load when the address holds one, and the dev questions are handed
  // over later by setQuestions. A counter drops an answer that arrives after a newer query.
  function setupSearch() {
    var input = document.getElementById("query");
    var status = document.getElementById("search-status");
    var out = document.getElementById("search-results");
    if (!input || !status || !out) return null;
    var picker = document.getElementById("search-data");
    var stamp = document.getElementById("search-snapshot");
    var devQuestions = new Map();
    var indexes = new Map();
    var loadings = new Map();
    var ticket = 0;
    var shown = null;

    // The records file the picker names. Anything that is not a corpus file name falls back to the
    // saved answers' records, so the page never fetches a name it was not given.
    function chosenFile() {
      return picker && CORPUS_FILE.test(picker.value) ? picker.value : SAVED_CORPUS;
    }

    function chosenLabel() {
      var option = picker && picker.options[picker.selectedIndex];
      return (option && option.getAttribute("data-snapshot")) || "";
    }

    function load(file) {
      if (indexes.has(file)) return Promise.resolve(indexes.get(file));
      if (!loadings.has(file)) {
        loadings.set(file, fetch(file)
          .then(function (response) { return response.json(); })
          .then(function (corpus) {
            var units = new Map();
            corpus.units.forEach(function (unit) { units.set(unit.id, unit); });
            var found = { search: window.OtisSearch.createSearch(corpus), units: units, total: corpus.units.length };
            indexes.set(file, found);
            return found;
          })
          .catch(function (error) {
            loadings.delete(file);
            throw error;
          }));
      }
      return loadings.get(file);
    }

    function run(query) {
      var mine = ++ticket;
      out.replaceChildren();
      if (stamp) stamp.textContent = "";
      if (!window.OtisSearch) {
        status.textContent = NO_SEARCH;
        return;
      }
      if (query === "") {
        status.textContent = "";
        writeHash(null, shown);
        return;
      }
      var problem = window.OtisSearch.questionProblem(query);
      if (problem) {
        status.textContent = problem;
        writeHash(null, shown);
        return;
      }
      writeHash(query);
      status.textContent = "Loading the records.";
      var label = chosenLabel();
      var file = chosenFile();
      load(file).then(function (found) {
        if (mine !== ticket) return;
        if (!found.search.onTopic(query)) {
          status.textContent = OFF_TOPIC;
          return;
        }
        var entries = found.search.search(query, SHOWN).map(function (pair) {
          var unit = found.units.get(pair[0]);
          return { unit: pair[0], source: unit.source, header: unit.header, excerpt: excerptOf(unit.body), score: pair[1] };
        });
        status.textContent = entries.length === 0 ? "No record matches these words."
          : entries.length === 1 ? "1 record matches, best first."
          : entries.length < SHOWN ? entries.length + " records match, best first."
          : "The top " + SHOWN + " of " + found.total.toLocaleString("en-GB") + " records, best first.";
        if (entries.some(function (entry) { return entry.score < PRINTS_AS_ZERO; })) {
          status.textContent += ZERO_NOTE;
        }
        // The gold records belong to the records the saved answers were made on, so a dev
        // question is only marked against them.
        var dev = file === SAVED_CORPUS ? devQuestions.get(query.trim()) : undefined;
        renderResults(out, entries, dev ? dev.evidence : null, dev ? dev.type === "abstain" : false);
        if (stamp && label) stamp.textContent = "Records as of " + label + ".";
      }, function () {
        if (mine === ticket) status.textContent = LOAD_FAILED;
      }).catch(function () {
        // The corpus loaded, but something went wrong building the results.
        if (mine !== ticket) return;
        out.replaceChildren();
        status.textContent = RENDER_FAILED;
      });
    }

    function setShown(questionId) {
      shown = questionId;
    }

    // A saved question's own search must use the records it was answered from, whatever the
    // picker showed before.
    function useSavedRecords() {
      if (!picker) return;
      for (var i = 0; i < picker.options.length; i++) {
        if (picker.options[i].value === SAVED_CORPUS) picker.selectedIndex = i;
      }
    }

    function setQuestions(questions) {
      devQuestions = new Map();
      questions.forEach(function (q) {
        if (typeof q.question === "string" && Array.isArray(q.evidence)) devQuestions.set(q.question, q);
      });
    }

    input.addEventListener("input", function () { run(input.value); });
    if (picker) picker.addEventListener("change", function () { run(input.value); });
    return {
      input: input, run: run, setQuestions: setQuestions, setShown: setShown,
      useSavedRecords: useSavedRecords
    };
  }

  window.OtisReplay = {
    renderQuestion: renderQuestion, renderList: renderList, renderSummary: renderSummary,
    renderSystems: renderSystems, renderResults: renderResults
  };

  var detail = document.getElementById("detail");
  if (!detail) return;
  // The search is wired before the saved answers load, so it works if they cannot be loaded and
  // nothing typed in the meantime is lost.
  var searching = setupSearch();
  var asked = queryFromHash();
  if (searching && asked !== null) {
    searching.input.value = asked;
    searching.run(asked);
  }
  // A pasted link or the Back button changes the address without reloading: apply a search link.
  window.addEventListener("hashchange", function () {
    var typed = queryFromHash();
    if (searching && typed !== null && typed !== searching.input.value) {
      searching.input.value = typed;
      searching.run(typed);
    }
  });
  fetch("data.json")
    .then(function (response) { return response.json(); })
    .then(function (data) {
      renderSummary(document.getElementById("summary"), data.meta);
      renderSystems(document.getElementById("systems"), data.meta);
      var buttons;
      var current = null;
      if (!Array.isArray(data.questions) || !data.questions.length) {
        detail.replaceChildren(element("p", "The saved answers hold no questions."));
        return;
      }
      if (searching) {
        searching.setQuestions(data.questions);
        // Marks for a dev question typed before the saved answers arrived.
        if (searching.input.value !== "") searching.run(searching.input.value);
      }
      function searchWith(question) {
        searching.useSavedRecords();
        searching.input.value = question.question;
        searching.run(question.question);
        document.getElementById("search").scrollIntoView({ block: "start" });
      }
      // quiet: the address holds a search, so the question shown first must not overwrite it.
      function show(question, bringIntoView, quiet) {
        current = question.id;
        if (searching) searching.setShown(question.id);
        renderQuestion(detail, data, question, searching ? searchWith : undefined);
        markSelected(buttons, question.id, bringIntoView);
        if (!quiet && QUESTION_ID.test(question.id)) window.location.hash = question.id;
      }
      function questionFromHash() {
        var wanted = window.location.hash.slice(1);
        if (!QUESTION_ID.test(wanted)) return null;
        return data.questions.filter(function (q) { return q.id === wanted; })[0] || null;
      }
      buttons = renderList(document.getElementById("list"), data, function (question) {
        show(question);
        // On a phone the answer sits below the list, so bring it into view.
        if (window.matchMedia("(max-width: 44rem)").matches) detail.scrollIntoView({ block: "start" });
      });
      // quiet is decided now, not at load: a query typed while the answers loaded owns the address.
      show(questionFromHash() || data.questions[0], true, queryFromHash() !== null);
      // The last change wins: a search address leaves the question alone, and the search handler
      // above deals with it.
      window.addEventListener("hashchange", function () {
        if (queryFromHash() !== null) return;
        var question = questionFromHash();
        if (question && question.id !== current) show(question, true);
      });
    })
    .catch(function () {
      detail.replaceChildren(element("p", "The saved answers could not be loaded. Serve this folder with " +
        "python -m http.server and open it from there."));
    });
})();
