// Test only. It is copied beside a copy of the replay page, with a plan file, and drives the real
// page the way a visitor would: typing in the box, changing the address, clicking. After the load
// and after every step it writes down what the page shows, and at the end it puts the notes on
// the html element for the test to read. The real page has a policy that forbids inline script, so
// this is an external file, and it changes nothing about the page's own code.
(function () {
  "use strict";
  var plan = window.__plan || [];
  var notes = [];
  // The page script has run its first pass by now but not its callbacks, which wait for the data
  // file. A visitor's Back button depends on the page adding no entry of its own.
  var firstLength = window.history.length;

  function texts(selector) {
    return Array.prototype.map.call(document.querySelectorAll(selector), function (node) {
      return node.textContent;
    });
  }

  function structure() {
    var section = document.getElementById("search");
    if (!section) return [];
    return Array.prototype.map.call(section.querySelectorAll("*"), function (node) {
      return {
        tag: node.tagName.toLowerCase(),
        attributes: Array.prototype.map.call(node.attributes, function (a) { return a.name; }),
        href: node.getAttribute("href"),
        rel: node.getAttribute("rel"),
        inResults: node.id !== "search-results" && !!node.closest("#search-results")
      };
    });
  }

  function topOf(node) {
    return node ? Math.round(node.getBoundingClientRect().top + window.scrollY) : null;
  }

  // Where things sit on the page, for the test that frames the GIF's scenes.
  function tops() {
    var footer = document.querySelector("footer");
    return {
      cards: topOf(document.querySelector("#detail .results")),
      records: topOf(document.querySelector("#detail .shown")),
      items: Array.prototype.map.call(document.querySelectorAll("#search-results ol > li"), topOf),
      note: topOf(document.querySelector("#search-results .needed-note")),
      end: footer ? Math.round(footer.getBoundingClientRect().bottom + window.scrollY) : null
    };
  }

  function note(label) {
    var input = document.getElementById("query");
    notes.push({
      label: label,
      hash: window.location.hash,
      query: input ? input.value : null,
      status: (document.getElementById("search-status") || {}).textContent || "",
      records: (document.getElementById("search-data") || {}).value || "",
      stamp: (document.getElementById("search-snapshot") || {}).textContent || "",
      ids: texts("#search-results ol > li .record-top a"),
      needed: texts("#search-results ol > li .badge"),
      missing: texts("#search-results .missing a"),
      notes: texts("#search-results .needed-note"),
      excerpts: texts("#search-results .excerpt"),
      detail: ((document.getElementById("detail") || {}).textContent || "").slice(0, 80),
      kicker: (document.querySelector("#detail .kicker") || {}).textContent || "",
      added: window.history.length - firstLength,
      tops: tops(),
      structure: structure(),
      errors: window.__errors
    });
  }

  function step(item) {
    var input = document.getElementById("query");
    if (item.sequence) {
      item.sequence.forEach(step);
    } else if (item.set !== undefined) {
      input.value = item.set;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    } else if (item.choose !== undefined) {
      var picker = document.getElementById("search-data");
      picker.value = item.choose;
      picker.dispatchEvent(new Event("change", { bubbles: true }));
    } else if (item.hash !== undefined) {
      window.location.hash = item.hash;
    } else if (item.click !== undefined) {
      document.querySelector(item.click).click();
    } else if (item.rejectUnhandled) {
      Promise.reject(new Error("nobody catches this"));
    } else if (item.breakSearch) {
      // A search that throws while the page builds results: the page catches it and says so.
      window.OtisSearch.createSearch = function () {
        return {
          onTopic: function () { return true; },
          search: function () { throw new Error("a broken search"); }
        };
      };
    } else if (item.breakRender) {
      // A failure after the list of hits is already on the page: the next thing added throws.
      var add = Element.prototype.appendChild;
      var armed = false;
      Element.prototype.appendChild = function (node) {
        if (armed) {
          armed = false;
          throw new Error("a broken render");
        }
        var added = add.call(this, node);
        if (this.id === "search-results" && node.className === "hits") armed = true;
        return added;
      };
    } else if (item.breakHistory) {
      // A browser may refuse many address writes in a short time (Safari throws after about 100).
      window.history.replaceState = function () { throw new Error("too many address changes"); };
    }
  }

  function run(index) {
    if (index >= plan.length) {
      document.documentElement.setAttribute("data-notes", JSON.stringify(notes));
      document.documentElement.setAttribute("data-done", "1");
      return;
    }
    step(plan[index]);
    setTimeout(function () { note("step " + index); run(index + 1); }, 150);
  }

  // Steps in window.__early run at once, before the page has its saved answers, to stand for a
  // visitor who types on a slow connection.
  (window.__early || []).forEach(step);

  window.addEventListener("load", function () {
    setTimeout(function () { note("load"); run(0); }, 300);
  });
})();
