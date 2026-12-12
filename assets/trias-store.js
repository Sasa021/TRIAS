/*
 * TRIAS shared data layer.
 * One place that reads and writes the localStorage keys used by the dashboard,
 * SOC, GRC and incident response pages, and tells every page when one changed.
 *
 * Updates reach other tabs through the storage event and a BroadcastChannel,
 * and reach other code in the same tab through subscribe(). A write that does
 * not change the stored text is skipped, so handlers that write back cannot
 * start an update loop. Everything stays in this browser: nothing is sent to a
 * server, and a different browser or device sees none of it.
 */
(function (root) {
  'use strict';

  var KEYS = {
    soc: 'trias_soc_data',
    socNotes: 'trias_soc_notes',
    socDash: 'trias_soc_dashboard',
    esc: 'trias_soc_escalations',
    grc: 'trias_grc_data',
    grcNotes: 'trias_grc_notes',
    grcDash: 'trias_grc_dashboard',
    ir: 'pele_ir_checklist',
    irNotes: 'pele_ir_notes'
  };

  var SHAPES = {};
  SHAPES[KEYS.soc] = 'array';
  SHAPES[KEYS.socNotes] = 'array';
  SHAPES[KEYS.esc] = 'array';
  SHAPES[KEYS.grcNotes] = 'array';
  SHAPES[KEYS.irNotes] = 'array';
  SHAPES[KEYS.socDash] = 'object';
  SHAPES[KEYS.grc] = 'object';
  SHAPES[KEYS.grcDash] = 'object';
  SHAPES[KEYS.ir] = 'object';

  var RESPONSE_STATUSES = ['open', 'investigating', 'resolved'];
  var RESPONSE_LABELS = { open: 'Open', investigating: 'Investigating', resolved: 'Resolved' };
  var SEV_MAP = { Critical: 'critical', High: 'high', Medium: 'medium', Low: 'low', Informational: 'informational' };
  var OWNERS = ['Mosa', 'Thabo', 'Amara', 'Riya'];

  var TAB_ID = Math.random().toString(36).slice(2) + Date.now().toString(36);
  var subscribers = [];
  var delivered = {};
  var channel = null;
  try {
    if (typeof root.BroadcastChannel === 'function') channel = new root.BroadcastChannel('trias-store');
  } catch (e) { channel = null; }

  function isKnownKey(key) {
    return Object.prototype.hasOwnProperty.call(SHAPES, key);
  }

  function readRaw(key) {
    try { return root.localStorage.getItem(key); } catch (e) { return null; }
  }

  function shapeOk(key, value) {
    var shape = SHAPES[key];
    if (shape === 'array') return Array.isArray(value);
    if (shape === 'object') return !!value && typeof value === 'object' && !Array.isArray(value);
    return true;
  }

  // Parsed value, or fallback when the key is missing, cleared, corrupted or the wrong shape.
  function get(key, fallback) {
    if (fallback === undefined) fallback = null;
    var raw = readRaw(key);
    if (raw == null) return fallback;
    var value;
    try { value = JSON.parse(raw); } catch (e) { return fallback; }
    return shapeOk(key, value) ? value : fallback;
  }

  function notify(key, source) {
    var value = get(key, null);
    subscribers.slice().forEach(function (sub) {
      if (sub.keys && sub.keys.indexOf(key) < 0) return;
      try {
        sub.fn({ key: key, value: value, source: source });
      } catch (err) {
        if (root.console && root.console.error) root.console.error('TriasStore subscriber failed for ' + key, err);
      }
    });
  }

  // Tell subscribers about a change once per distinct stored value.
  function announce(key, source, force) {
    var raw = readRaw(key);
    if (!force && Object.prototype.hasOwnProperty.call(delivered, key) && delivered[key] === raw) return;
    delivered[key] = raw;
    notify(key, source);
  }

  function announceAll(source) {
    Object.keys(SHAPES).forEach(function (key) { announce(key, source, false); });
  }

  // Returns true when the stored value changed.
  function set(key, value) {
    var raw;
    try { raw = JSON.stringify(value); } catch (e) { return false; }
    if (raw === undefined) return false;
    if (readRaw(key) === raw) return false;
    try { root.localStorage.setItem(key, raw); } catch (e) { return false; }
    announce(key, 'local', true);
    if (channel) {
      try { channel.postMessage({ key: key, from: TAB_ID }); } catch (e) {}
    }
    return true;
  }

  function remove(key) {
    if (readRaw(key) == null) return false;
    try { root.localStorage.removeItem(key); } catch (e) { return false; }
    announce(key, 'local', true);
    if (channel) {
      try { channel.postMessage({ key: key, from: TAB_ID }); } catch (e) {}
    }
    return true;
  }

  // Read, change and write back. The mutator may change the value in place or return a new one.
  function update(key, fallback, mutator) {
    var value = get(key, fallback);
    var out = mutator(value);
    return set(key, out === undefined ? value : out);
  }

  // keys: one key, a list of keys, or null for every key. Returns an unsubscribe function.
  function subscribe(keys, fn) {
    var list = null;
    if (typeof keys === 'string') list = [keys];
    else if (Array.isArray(keys)) list = keys.slice();
    var sub = { keys: list, fn: fn };
    subscribers.push(sub);
    return function () {
      var at = subscribers.indexOf(sub);
      if (at >= 0) subscribers.splice(at, 1);
    };
  }

  root.addEventListener('storage', function (event) {
    if (event.storageArea && event.storageArea !== root.localStorage) return;
    if (event.key === null) announceAll('remote');
    else if (isKnownKey(event.key)) announce(event.key, 'remote', false);
  });
  if (channel) {
    channel.onmessage = function (message) {
      var data = message && message.data;
      if (!data || data.from === TAB_ID || !isKnownKey(data.key)) return;
      announce(data.key, 'remote', false);
    };
  }
  // A tab restored from the back forward cache or a sleeping tab may have missed events.
  root.addEventListener('focus', function () { announceAll('remote'); });
  root.addEventListener('pageshow', function (event) { if (event.persisted) announceAll('remote'); });
  Object.keys(SHAPES).forEach(function (key) { delivered[key] = readRaw(key); });

  // SOC alerts

  function isOpen(alert) {
    return String((alert && alert.status) || '').indexOf('Closed') !== 0;
  }

  function socAlerts() {
    var alerts = get(KEYS.soc, null);
    return alerts ? alerts.filter(function (a) { return a && typeof a === 'object' && a.id; }) : null;
  }

  function socMetrics(alerts) {
    alerts = alerts || [];
    var open = alerts.filter(isOpen);
    var criticalHigh = open.filter(function (a) { return a.severity === 'Critical' || a.severity === 'High'; }).length;
    var triaged = alerts.filter(function (a) { return a.triagedAt && a.ts && a.triagedAt >= a.ts; });
    var mttt = null;
    if (triaged.length) {
      var sum = triaged.reduce(function (total, a) { return total + (a.triagedAt - a.ts); }, 0);
      mttt = Math.round(sum / triaged.length / 60000);
    }
    var closed = alerts.filter(function (a) { return String(a.status || '').indexOf('Closed') === 0; });
    var tp = closed.filter(function (a) { return a.status === 'Closed: True positive'; }).length;
    var tpRate = closed.length ? Math.round(tp / closed.length * 100) : null;
    return { openAlerts: open.length, criticalHigh: criticalHigh, mttt: mttt, tpRate: tpRate, open: open };
  }

  function publishSocDashboard(alerts) {
    var m = socMetrics(alerts);
    var latest = m.open.slice().sort(function (a, b) { return b.ts - a.ts; }).slice(0, 5).map(function (a) {
      return { id: a.id, title: a.title, source: a.source, severity: a.severity, ts: a.ts };
    });
    return set(KEYS.socDash, {
      openAlerts: m.openAlerts,
      criticalHigh: m.criticalHigh,
      mttt: m.mttt,
      tpRate: m.tpRate,
      latest: latest
    });
  }

  // Saves the queue and refreshes the summary the dashboard reads.
  function saveSocAlerts(alerts) {
    var changed = set(KEYS.soc, alerts);
    publishSocDashboard(alerts);
    return changed;
  }

  // Escalations, GRC incidents and response status

  function escalations() {
    return get(KEYS.esc, []).filter(function (e) { return e && typeof e === 'object' && e.alertId; });
  }

  function cleanStatus(status) {
    return RESPONSE_STATUSES.indexOf(status) >= 0 ? status : 'open';
  }

  function nextIncId(incidents) {
    var max = 0;
    (incidents || []).forEach(function (inc) {
      var match = /^INC-(\d+)$/.exec((inc && inc.id) || '');
      if (match) max = Math.max(max, parseInt(match[1], 10));
    });
    return 'INC-' + String(max + 1).padStart(3, '0');
  }

  // Adds a GRC incident for every escalation that has none. Works on a data object, returns true if it changed.
  function mergeEscalationsInto(data) {
    if (!data || !Array.isArray(data.incidents)) return false;
    var changed = false;
    escalations().forEach(function (esc) {
      if (esc.grcDismissed) return;
      var exists = data.incidents.some(function (inc) { return inc && inc.socAlertId === esc.alertId; });
      if (exists) return;
      data.incidents.unshift({
        id: nextIncId(data.incidents),
        title: esc.title || 'SOC escalation',
        sev: SEV_MAP[esc.severity] || 'medium',
        type: 'SOC escalation',
        reg: 'ISO 27001',
        owner: OWNERS.indexOf(esc.analyst) >= 0 ? esc.analyst : 'Mosa',
        status: cleanStatus(esc.status),
        ts: esc.ts || Date.now(),
        socAlertId: esc.alertId
      });
      changed = true;
    });
    return changed;
  }

  // Pushes escalations into saved GRC data. If GRC was never saved, the GRC page does it when it opens.
  function syncEscalationsToGrc() {
    var data = get(KEYS.grc, null);
    if (!data || !Array.isArray(data.incidents)) return false;
    if (!mergeEscalationsInto(data)) return false;
    return set(KEYS.grc, data);
  }

  // Records an escalation (once per alert) and links it into GRC. Returns the record.
  function escalate(alert) {
    var items = escalations();
    var record = null;
    for (var i = 0; i < items.length; i++) if (items[i].alertId === alert.id) record = items[i];
    if (!record) {
      record = {
        alertId: alert.id,
        title: alert.title,
        severity: alert.severity,
        source: alert.source,
        asset: alert.asset,
        tactic: alert.tactic,
        technique: alert.technique,
        techniqueName: alert.techniqueName,
        analyst: alert.analyst || '',
        status: 'open',
        ts: Date.now()
      };
      items.unshift(record);
      set(KEYS.esc, items);
    }
    syncEscalationsToGrc();
    return record;
  }

  // Sets the response status of an escalated alert in the escalation record and in its GRC incident.
  function setResponseStatus(alertId, status) {
    status = cleanStatus(status);
    var changed = false;
    var items = escalations();
    var touched = false;
    items.forEach(function (esc) {
      if (esc.alertId === alertId && esc.status !== status) { esc.status = status; touched = true; }
    });
    if (touched) changed = set(KEYS.esc, items) || changed;
    var data = get(KEYS.grc, null);
    if (data && Array.isArray(data.incidents)) {
      var grcTouched = false;
      data.incidents.forEach(function (inc) {
        if (inc && inc.socAlertId === alertId && inc.status !== status) { inc.status = status; grcTouched = true; }
      });
      if (grcTouched) changed = set(KEYS.grc, data) || changed;
    }
    return changed;
  }

  // What IR and GRC currently say about an alert.
  function responseFor(alertId) {
    var esc = null;
    escalations().forEach(function (item) { if (item.alertId === alertId) esc = item; });
    if (!esc) return null;
    var data = get(KEYS.grc, null);
    var incident = null;
    if (data && Array.isArray(data.incidents)) {
      data.incidents.forEach(function (inc) { if (inc && inc.socAlertId === alertId) incident = inc; });
    }
    return {
      status: cleanStatus(esc.status),
      label: RESPONSE_LABELS[cleanStatus(esc.status)],
      incidentId: incident ? incident.id : ''
    };
  }

  // GRC user removed the linked incident: keep the escalation but do not re-create the incident.
  function dismissGrcIncident(alertId) {
    var items = escalations();
    var touched = false;
    items.forEach(function (esc) {
      if (esc.alertId === alertId && !esc.grcDismissed) { esc.grcDismissed = true; touched = true; }
    });
    return touched ? set(KEYS.esc, items) : false;
  }

  // Reset demo data: drop escalations and the GRC incidents they created.
  function clearEscalations() {
    set(KEYS.esc, []);
    var data = get(KEYS.grc, null);
    if (data && Array.isArray(data.incidents)) {
      var kept = data.incidents.filter(function (inc) { return !(inc && inc.socAlertId); });
      if (kept.length !== data.incidents.length) {
        data.incidents = kept;
        set(KEYS.grc, data);
      }
    }
  }

  // Sidebar badges, shared by every page

  function countBadge(el, count) {
    if (count == null) { el.hidden = true; return; }
    el.hidden = false;
    el.textContent = String(count);
  }

  function renderBadges() {
    if (!root.document) return;
    var alerts = socAlerts();
    var socOpen = alerts ? socMetrics(alerts).openAlerts : null;
    var irOpen = escalations().filter(function (e) { return cleanStatus(e.status) !== 'resolved'; }).length;
    Array.prototype.forEach.call(root.document.querySelectorAll('[data-soc-open]'), function (el) { countBadge(el, socOpen); });
    Array.prototype.forEach.call(root.document.querySelectorAll('[data-ir-open]'), function (el) { countBadge(el, irOpen || null); });
  }

  function injectBadgeStyle() {
    var doc = root.document;
    if (!doc || doc.getElementById('trias-store-style')) return;
    var style = doc.createElement('style');
    style.id = 'trias-store-style';
    style.textContent = '.nav-badge{margin-left:auto;font-family:"Space Mono",monospace;font-size:10px;font-weight:700;line-height:1;' +
      'padding:3px 6px;border-radius:9px;background:rgba(255,255,255,0.14);color:#fff;}.nav-badge[hidden]{display:none;}';
    doc.head.appendChild(style);
  }

  function initBadges() {
    injectBadgeStyle();
    renderBadges();
    subscribe([KEYS.soc, KEYS.socDash, KEYS.esc], renderBadges);
  }

  if (root.document) {
    if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', initBadges);
    else initBadges();
  }

  // Repair a missing or corrupted dashboard summary when the queue exists.
  (function heal() {
    var alerts = socAlerts();
    if (alerts && !get(KEYS.socDash, null)) publishSocDashboard(alerts);
  })();

  root.TriasStore = {
    KEYS: KEYS,
    RESPONSE_STATUSES: RESPONSE_STATUSES,
    RESPONSE_LABELS: RESPONSE_LABELS,
    get: get,
    set: set,
    remove: remove,
    update: update,
    subscribe: subscribe,
    isOpen: isOpen,
    socAlerts: socAlerts,
    socMetrics: socMetrics,
    publishSocDashboard: publishSocDashboard,
    saveSocAlerts: saveSocAlerts,
    escalations: escalations,
    nextIncId: nextIncId,
    mergeEscalationsInto: mergeEscalationsInto,
    syncEscalationsToGrc: syncEscalationsToGrc,
    escalate: escalate,
    setResponseStatus: setResponseStatus,
    responseFor: responseFor,
    dismissGrcIncident: dismissGrcIncident,
    clearEscalations: clearEscalations
  };
})(window);
