/* View registry: each js/views/*.js file registers one builder here. The
 * shell (app.js) calls ANOVEXViews[name] and receives a DOM node. */
window.ANOVEXViews = window.ANOVEXViews || {};
(function () {
  'use strict';
  const listeners = {};

  window.ANOVEXViews.emit = function (name) {
    (listeners[name] || []).forEach(function (fn) {
      try { fn(); } catch (error) { /* view may have been unmounted */ }
    });
  };

  window.ANOVEXViews.on = function (name, fn) {
    (listeners[name] = listeners[name] || []).push(fn);
    return function () {
      listeners[name] = (listeners[name] || []).filter(function (item) { return item !== fn; });
    };
  };
})();
