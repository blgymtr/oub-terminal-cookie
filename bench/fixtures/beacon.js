(function () {
  window.__benchSend = function (key, val, replace) {
    try {
      var body = JSON.stringify({ key: key, val: val, replace: Boolean(replace) });
      var url = 'http://app.acme.example:' + location.port + '/api/bench/event';
      if (navigator && typeof navigator.sendBeacon === 'function') {
        navigator.sendBeacon(url, new Blob([body], { type: 'text/plain' }));
        return;
      }
      fetch(url, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: body }).catch(function () {});
    } catch (e) {}
  };
})();
