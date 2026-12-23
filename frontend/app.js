'use strict';

var PROBE_TIMEOUT_MS = 8000;
var RETRY_DELAY_MS = 500;

var resultsBody = document.querySelector('#results tbody');
var summary = document.getElementById('summary');
var rerun = document.getElementById('rerun');

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch (e) {
    return url;
  }
}

function probe(url, timeoutMs) {
  var ctrl = new AbortController();
  var timer = setTimeout(function () {
    ctrl.abort();
  }, timeoutMs);
  return fetch(url, {
    method: 'GET',
    mode: 'no-cors',
    cache: 'no-store',
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
    signal: ctrl.signal
  }).then(
    function () { return true; },
    function () { return false; }
  ).finally(function () {
    clearTimeout(timer);
  });
}

async function checkServer(entry, tdResult) {
  if (!(await probe(entry.ok_url, PROBE_TIMEOUT_MS))) {
    tdResult.textContent = '⚠️ Inconclusive (server unreachable)';
    tdResult.className = 'pending';
    return 'inconclusive';
  }
  var accepted = await probe(entry.boringfail_url, PROBE_TIMEOUT_MS);
  if (!accepted) {
    await new Promise(function (resolve) { setTimeout(resolve, RETRY_DELAY_MS); });
    accepted = await probe(entry.boringfail_url, PROBE_TIMEOUT_MS);
  }
  if (accepted) {
    tdResult.textContent = '❌ Affected';
    tdResult.className = 'bad';
    return 'affected';
  }
  tdResult.textContent = '✅ Not affected';
  tdResult.className = 'good';
  return 'safe';
}

async function runCheck() {
  rerun.disabled = true;
  summary.textContent = '';
  resultsBody.textContent = '';

  var servers;
  try {
    var res = await fetch('servers.json?ts=' + Date.now(), { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    var doc = await res.json();
    if (!doc || !Array.isArray(doc.servers)) throw new Error('invalid servers.json');
    servers = doc.servers.filter(function (s) {
      return typeof s.ok_url === 'string' && typeof s.boringfail_url === 'string';
    });
    if (servers.length === 0) throw new Error('no servers configured');
  } catch (err) {
    summary.textContent = 'Could not load servers.json (' + err.message + ').';
    rerun.disabled = false;
    return;
  }

  var cells = servers.map(function (entry) {
    var tr = document.createElement('tr');
    var tdName = document.createElement('td');
    var a = document.createElement('a');
    a.href = entry.boringfail_url;
    a.rel = 'noopener';
    a.target = '_blank';
    a.textContent = entry.name || hostOf(entry.boringfail_url);
    tdName.appendChild(a);

    var tdResult = document.createElement('td');
    tdResult.textContent = 'checking…';
    tdResult.className = 'pending';

    tr.append(tdName, tdResult);
    resultsBody.appendChild(tr);
    return tdResult;
  });

  var verdicts = await Promise.all(servers.map(function (entry, i) {
    return checkServer(entry, cells[i]);
  }));

  var affected = verdicts.filter(function (v) { return v === 'affected'; }).length;
  var inconclusive = verdicts.filter(function (v) { return v === 'inconclusive'; }).length;

  if (affected > 0) {
    summary.textContent = 'Your client accepted the malformed certificate chain. Update your OS and Safari.';
  } else if (inconclusive === servers.length) {
    summary.textContent = 'Could not reach any check server. Ports 8443/8444 may be blocked on your network.';
  } else {
    summary.textContent = 'Your client rejected the malformed certificate chain.';
  }

  rerun.textContent = 'Run again';
  rerun.disabled = false;
}

document.addEventListener('DOMContentLoaded', function () {
  rerun.addEventListener('click', runCheck);
  runCheck();
});
