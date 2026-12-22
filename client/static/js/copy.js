// Adds a "Copy" button to every element marked data-copy (the attribute value
// names what is copied, for screen readers). Buttons only exist when this script
// runs, so the server's HTML stays clean.
(function () {
  "use strict";

  function fallback(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    area.remove();
    return ok;
  }

  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; },
        function () { return fallback(text); });
    }
    return Promise.resolve(fallback(text));
  }

  function attach(el) {
    var value = el.textContent.trim();
    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy-btn";
    button.textContent = "Copy";
    button.setAttribute("aria-label", "Copy " + el.getAttribute("data-copy"));
    button.addEventListener("click", function () {
      copy(value).then(function (ok) {
        button.textContent = ok ? "Copied!" : "Press Ctrl+C";
        button.classList.toggle("copied", ok);
        if (!ok) {
          var range = document.createRange();
          range.selectNodeContents(el);
          window.getSelection().removeAllRanges();
          window.getSelection().addRange(range);
        }
        setTimeout(function () { button.textContent = "Copy"; button.classList.remove("copied"); }, 1600);
      });
    });
    el.removeAttribute("data-copy-pending");
    if (el.tagName === "PRE") el.parentNode.insertBefore(button, el);
    else el.parentNode.insertBefore(button, el.nextSibling);
    // keep a value and its button together when the parent is a grid
    if (el.parentNode.classList.contains("kv")) {
      var wrap = document.createElement("span");
      wrap.className = "with-copy";
      el.parentNode.insertBefore(wrap, el);
      wrap.appendChild(el);
      wrap.appendChild(button);
    }
    el.setAttribute("data-copy-ready", "1");
  }

  window.addCopyButtons = function (root) {
    root.querySelectorAll("[data-copy]:not([data-copy-ready])").forEach(attach);
  };
  window.addCopyButtons(document);
})();
