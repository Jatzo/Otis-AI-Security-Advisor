// Test only. It is loaded before the page's own scripts, so it sees a script error from the first
// run, and it counts a promise that rejects with nobody to catch it: the page does its work in
// fetch callbacks, where a throw is a rejection and not an error event. search_probe.js reports
// the count.
window.__errors = 0;
window.addEventListener("error", function () { window.__errors += 1; });
window.addEventListener("unhandledrejection", function () { window.__errors += 1; });
