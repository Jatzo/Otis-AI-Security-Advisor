// The search behind the replay page. It has no page code in it, so Node can load it for tests.
//
// It is a port of the real system's keyword search (the R1 setting): the same words, the same
// query terms, the same BM25 scores and the same order as SQLite FTS5, and the same checks on what
// a visitor may type. tests/fixtures/search-golden.json holds what the Python code answers for
// the dev questions and a list of made-up queries, and tests/js/search.test.js holds this file to
// it.
//
// Words. The splitting must give the same words as FTS5 with the tokenizer "unicode61
// remove_diacritics 2". ASCII is handled here: letters and digits are words, lower-cased, and
// everything else ends a word. For any other character the page uses the fold table that
// scripts/build_search_index.py asked SQLite for, so no Unicode rule is copied by hand. A table
// value is the text the character becomes inside a word (empty when a diacritic is dropped), and
// null when the character ends a word.
//
// IDs and word characters. Python's pattern for an ID accepts a few hundred characters outside
// ASCII (every decimal digit in Unicode, and four letters that match when case is ignored), and
// the gate's check on the characters round a package name uses Python's \w. The page does not
// trust the Unicode tables in the browser to agree with Python's: it builds both from lists the
// build script found by trying every code point, which are corpus.ids and corpus.words. The file
// uses no regular expression lookbehind, so it loads in browsers before Safari 16.4.
//
// This file owns the name OtisSearch on the global object. A page script that needs the search
// reads it from there and does not set anything on it.

(function (root) {
  "use strict";

  const MAX_TERMS = 64;
  // FTS5's bm25() defaults and its floor for a word in more than half the units. They must match
  // SQLite exactly or the scores and the order drift.
  const K1 = 1.2;
  const B = 0.75;
  const IDF_FLOOR = 1e-6;
  const MAX_CHARS = 500;
  const DEPTH = 100; // advisor.retrieval.pipeline.DEPTH: how many units the real search fetches
  // The characters Python's str.strip() removes. JavaScript's trim() differs (it removes U+FEFF
  // and keeps U+001C to U+001F and U+0085), so the list is written out.
  const PYTHON_SPACE =
    "\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
  const ONLY_SPACE = new RegExp("^[" + PYTHON_SPACE + "]*$");
  const UNREADABLE = "The question has characters that cannot be read.";

  // Valid for corpus text and query terms only: a non-ASCII character missing from the fold table
  // ends a word, which FTS5 would not do for every such character.
  function tokenize(text, fold) {
    const words = [];
    let current = "";
    for (const character of text) {
      const code = character.codePointAt(0);
      let piece = null;
      if (code < 128) {
        if ((code >= 48 && code <= 57) || (code >= 97 && code <= 122)) {
          piece = character;
        } else if (code >= 65 && code <= 90) {
          piece = character.toLowerCase();
        }
      } else if (Object.prototype.hasOwnProperty.call(fold, character)) {
        piece = fold[character];
      }
      if (piece === null) {
        if (current !== "") {
          words.push(current);
          current = "";
        }
      } else {
        current += piece;
      }
    }
    if (current !== "") {
      words.push(current);
    }
    return words;
  }

  function hasLoneSurrogate(text) {
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = text.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          return true;
        }
        i += 1;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        return true;
      }
    }
    return false;
  }

  // What Python's limits.question_problem says about a question, or null.
  function questionProblem(text) {
    if (typeof text !== "string" || ONLY_SPACE.test(text)) {
      return "Type a question about an advisory or a package.";
    }
    // A string of over twice the limit in UTF-16 units has more than the limit in code points, so
    // a huge paste is refused without being split into characters first.
    if (text.length > 2 * MAX_CHARS || [...text].length > MAX_CHARS) {
      return "Keep the question under " + MAX_CHARS + " characters.";
    }
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code < 32 && code !== 10 && code !== 9) {
        return UNREADABLE;
      }
    }
    if (hasLoneSurrogate(text)) {
      return UNREADABLE;
    }
    return null;
  }

  const codeEscape = (code) => "\\u{" + code.toString(16) + "}";

  function characterClass(characters) {
    return Array.from(characters, (c) => codeEscape(c.codePointAt(0))).join("");
  }

  // Python's ID pattern, GHSA(?:-[0-9a-z]{4}){3}|CVE-\d{4}-\d{4,} with the flag that ignores case,
  // written without that flag so each class is exactly the characters the build script found.
  function idPattern(ids, flags) {
    const digit = "[0-9" + characterClass(ids.digits) + "]";
    const body = "[0-9a-zA-Z" + characterClass(ids.letters) + "]";
    const ess = "[sS" + characterClass(ids.s) + "]";
    const ghsa = "[Gg][Hh]" + ess + "[Aa](?:-" + body + "{4}){3}";
    const cve = "[Cc][Vv][Ee]-" + digit + "{4}-" + digit + "{4,}";
    return new RegExp(ghsa + "|" + cve, flags);
  }

  // Python's str.lower() as far as the gate can see it. The names are ASCII, so only ASCII letters
  // and the two characters that lower-case into ASCII matter: U+0130 and the Kelvin sign. Any other
  // character stays as it is, because a browser's toLowerCase() can know capitals Python's older
  // tables do not, and the page must give Python's answer.
  function lowerLikePython(text) {
    let lowered = "";
    for (const character of text) {
      const code = character.codePointAt(0);
      if (code < 128) {
        lowered += character.toLowerCase();
      } else if (code === 0x130) {
        lowered += "i\u0307";
      } else if (code === 0x212a) {
        lowered += "k";
      } else {
        lowered += character;
      }
    }
    return lowered;
  }

  // Whether one character is one Python's \w accepts: ASCII letters, digits and _, and the
  // ranges the build script found.
  function wordTest(ranges) {
    const extra = ranges.map(
      ([first, last]) => codeEscape(first) + (last > first ? "-" + codeEscape(last) : "")
    );
    return new RegExp("^[0-9A-Za-z_" + extra.join("") + "]$", "u");
  }

  // The package names the topic gate looks for. A name counts when it is not part of a longer
  // word, path or version: Python's (?<![\w.-])name(?![\w-]), written as a scan because the
  // lookbehind is not in older browsers. Every place the name occurs is tried, overlaps included.
  function namesPackage(lowered, names, isWord) {
    for (const name of names) {
      if (name === "") {
        continue;
      }
      let at = lowered.indexOf(name);
      while (at !== -1) {
        const end = at + name.length;
        // Two UTF-16 units either side, so a character outside the BMP is read whole.
        const before = Array.from(lowered.slice(Math.max(0, at - 2), at)).pop();
        const after = Array.from(lowered.slice(end, end + 2))[0];
        const joinsBefore =
          before !== undefined && (isWord.test(before) || before === "." || before === "-");
        const joinsAfter = after !== undefined && (isWord.test(after) || after === "-");
        if (!joinsBefore && !joinsAfter) {
          return true;
        }
        at = lowered.indexOf(name, at + 1);
      }
    }
    return false;
  }

  // Every ASCII word once (ignoring case) after the ID phrases, cut at 64 terms, as in Python's
  // match_expression. A term is the text inside the quotes.
  function matchTerms(query, finder) {
    const terms = (query.match(finder) || []).map((found) => found.replace(/-/g, " "));
    const seen = new Set();
    for (const word of query.match(/[A-Za-z0-9]+/g) || []) {
      const lowered = word.toLowerCase();
      if (!seen.has(lowered)) {
        seen.add(lowered);
        terms.push(word);
      }
    }
    return terms.slice(0, MAX_TERMS);
  }

  // How many times a phrase occurs in each unit: a map from unit number to a count.
  function phraseCounts(positions, words) {
    const counts = new Map();
    const first = positions.get(words[0]);
    if (!first) {
      return counts;
    }
    for (const [unit, starts] of first) {
      const rest = [];
      for (let k = 1; k < words.length; k++) {
        const where = positions.get(words[k]);
        const here = where && where.get(unit);
        if (!here) {
          break;
        }
        rest.push(new Set(here));
      }
      if (rest.length !== words.length - 1) {
        continue;
      }
      let found = 0;
      for (const start of starts) {
        if (rest.every((set, k) => set.has(start + k + 1))) {
          found += 1;
        }
      }
      if (found > 0) {
        counts.set(unit, found);
      }
    }
    return counts;
  }

  // The search over one corpus ({fold, ids, names, units, words}). Building it reads every unit
  // once. Queries must be strings: questionProblem is the gate for anything else.
  function createSearch(corpus) {
    const finder = idPattern(corpus.ids, "gu");
    const anyId = idPattern(corpus.ids, "u");
    const isWord = wordTest(corpus.words);
    const ids = corpus.units.map((unit) => unit.id);
    const lengths = [];
    const positions = new Map();
    corpus.units.forEach((unit, number) => {
      const words = tokenize(unit.header + "\n" + unit.body, corpus.fold);
      lengths.push(words.length);
      words.forEach((word, place) => {
        if (!positions.has(word)) {
          positions.set(word, new Map());
        }
        const units = positions.get(word);
        if (!units.has(number)) {
          units.set(number, []);
        }
        units.get(number).push(place);
      });
    });
    const total = ids.length;
    const average = lengths.reduce((a, b) => a + b, 0) / total;

    // The FTS5 query the real system would send. The page does not show it; the parity test
    // compares it with Python's match_expression.
    function expression(query) {
      return matchTerms(query, finder)
        .map((term) => '"' + term + '"')
        .join(" OR ");
    }

    // Best first: [unit id, score]. FTS5 ranks by a negated score and breaks ties by unit id.
    function search(query, limit = DEPTH) {
      if (!Number.isInteger(limit) || limit < 0) {
        throw new RangeError("limit must be a whole number, 0 or more");
      }
      const scores = new Map();
      for (const term of matchTerms(query, finder)) {
        const words = tokenize(term, corpus.fold);
        if (words.length === 0) {
          continue;
        }
        const counts = phraseCounts(positions, words);
        const n = counts.size;
        let idf = Math.log((total - n + 0.5) / (n + 0.5));
        if (idf <= 0) {
          idf = IDF_FLOOR;
        }
        for (const [unit, tf] of counts) {
          const length = (B * lengths[unit]) / average;
          const part = idf * ((tf * (K1 + 1)) / (tf + K1 * (1 - B + length)));
          scores.set(unit, (scores.get(unit) || 0) + part);
        }
      }
      const ranked = [...scores].map(([unit, score]) => [ids[unit], score]);
      ranked.sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      return ranked.slice(0, limit);
    }

    // Python's limits.on_topic: an advisory or CVE ID, or one of the package names.
    function onTopic(text) {
      if (anyId.test(text)) {
        return true;
      }
      return namesPackage(lowerLikePython(text), corpus.names, isWord);
    }

    return { expression, search, onTopic };
  }

  const api = { tokenize, questionProblem, createSearch };
  root.OtisSearch = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(globalThis);
