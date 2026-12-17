/*
 * TRIAS Sentinel export importer.
 * Turns a CSV or JSON export from Microsoft Sentinel into TRIAS SOC alerts.
 * Pure functions only: no DOM, no network, no storage. soc.html reads the file
 * in the browser with FileReader and passes the text in, so nothing is uploaded.
 * The same file runs under Node for tests/sentinel-import.test.js.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SentinelImport = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAX_BYTES = 4 * 1024 * 1024;
  var MAX_ROWS = 2000;

  var TACTICS = [
    'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence',
    'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
    'Collection', 'Command and Control', 'Exfiltration', 'Impact'
  ];

  // Canonical column name, whether it is required, and the header spellings accepted (compared lowercase, letters and digits only).
  var COLUMNS = [
    { name: 'IncidentNumber', required: true, aliases: ['incidentnumber', 'incidentid', 'number', 'incidentno'] },
    { name: 'Title', required: true, aliases: ['title', 'alertname', 'displayname'] },
    { name: 'Severity', required: true, aliases: ['severity', 'alertseverity', 'incidentseverity'] },
    { name: 'Status', required: true, aliases: ['status', 'incidentstatus'] },
    { name: 'CreatedTime', required: true, aliases: ['createdtime', 'timegenerated', 'timecreated', 'creationtime', 'createdtimeutc', 'created', 'createdon'] },
    { name: 'Classification', required: false, aliases: ['classification'] },
    { name: 'FirstModifiedTime', required: false, aliases: ['firstmodifiedtime', 'firstmodified'] },
    { name: 'ProviderName', required: false, aliases: ['providername', 'provider', 'source'] },
    { name: 'ProductNames', required: false, aliases: ['productnames', 'productname', 'alertproductnames'] },
    { name: 'CompromisedEntity', required: false, aliases: ['compromisedentity', 'entity', 'entities', 'affectedentity', 'hostname'] },
    { name: 'Tactics', required: false, aliases: ['tactics', 'tactic', 'mitretactics'] },
    { name: 'Techniques', required: false, aliases: ['techniques', 'technique', 'mitretechniques'] }
  ];

  function normHeader(text) {
    return String(text == null ? '' : text).replace(/^\uFEFF/, '').toLowerCase().replace(/[^a-z0-9]/g, '');
  }

  // CSV: quoted fields, doubled quotes, line breaks inside quotes, CRLF, BOM, and comma, semicolon or tab separators.
  function detectDelimiter(text) {
    var firstLine = '';
    var inQuotes = false;
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      if (ch === '"') inQuotes = !inQuotes;
      if (!inQuotes && (ch === '\n' || ch === '\r')) break;
      firstLine += ch;
    }
    var best = ',';
    var bestCount = 0;
    [',', ';', '\t'].forEach(function (d) {
      var count = 0;
      var q = false;
      for (var j = 0; j < firstLine.length; j++) {
        var c = firstLine.charAt(j);
        if (c === '"') q = !q;
        else if (c === d && !q) count++;
      }
      if (count > bestCount) { best = d; bestCount = count; }
    });
    return best;
  }

  function parseCsv(text) {
    text = String(text == null ? '' : text).replace(/^\uFEFF/, '');
    var delimiter = detectDelimiter(text);
    var rows = [];
    var row = [];
    var field = '';
    var inQuotes = false;
    var i = 0;
    var n = text.length;
    while (i < n) {
      var ch = text.charAt(i);
      if (inQuotes) {
        if (ch === '"') {
          if (text.charAt(i + 1) === '"') { field += '"'; i += 2; continue; }
          inQuotes = false; i++; continue;
        }
        field += ch; i++; continue;
      }
      if (ch === '"' && field === '') { inQuotes = true; i++; continue; }
      if (ch === delimiter) { row.push(field); field = ''; i++; continue; }
      if (ch === '\r' || ch === '\n') {
        if (ch === '\r' && text.charAt(i + 1) === '\n') i++;
        row.push(field); field = '';
        rows.push(row); row = [];
        i++; continue;
      }
      field += ch; i++;
    }
    if (field !== '' || row.length) { row.push(field); rows.push(row); }
    rows = rows.filter(function (r) { return r.some(function (cell) { return String(cell).trim() !== ''; }); });
    return { rows: rows, delimiter: delimiter, unterminatedQuote: inQuotes };
  }

  // JSON: an array of objects, {"value": [...]}, or the Log Analytics shape {"tables":[{"columns":[{"name":...}],"rows":[[...]]}]}.
  function parseJson(text) {
    var data = JSON.parse(String(text).replace(/^\uFEFF/, ''));
    if (data && Array.isArray(data.tables) && data.tables.length) {
      var table = data.tables[0];
      var names = (table.columns || []).map(function (c) { return c.name; });
      return (table.rows || []).map(function (r) {
        var o = {};
        names.forEach(function (nm, idx) { o[nm] = r[idx]; });
        return o;
      });
    }
    if (data && Array.isArray(data.value)) data = data.value;
    if (!Array.isArray(data)) throw new Error('The JSON file must contain a list of incidents.');
    return data.filter(function (item) { return item && typeof item === 'object' && !Array.isArray(item); });
  }

  function cellText(value) {
    if (value == null) return '';
    if (typeof value === 'object') { try { return JSON.stringify(value); } catch (e) { return ''; } }
    return String(value).trim();
  }

  // Match the headers in the file to canonical column names.
  function mapHeaders(headers) {
    var found = {};
    var norm = headers.map(normHeader);
    COLUMNS.forEach(function (col) {
      // An exact canonical name wins over a looser alias.
      var idx = norm.indexOf(normHeader(col.name));
      if (idx < 0) {
        for (var a = 0; a < col.aliases.length && idx < 0; a++) {
          var hit = norm.indexOf(col.aliases[a]);
          if (hit >= 0 && !isClaimed(found, hit)) idx = hit;
        }
      }
      if (idx >= 0) found[col.name] = idx;
    });
    return found;
  }

  function isClaimed(found, idx) {
    return Object.keys(found).some(function (k) { return found[k] === idx; });
  }

  function parseTime(value) {
    var text = cellText(value);
    if (!text) return null;
    // Sentinel writes up to seven fractional digits; browsers only promise three.
    text = text.replace(/(\.\d{3})\d+/, '$1');
    var ms = Date.parse(text);
    if (isNaN(ms) && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(text)) ms = Date.parse(text.replace(' ', 'T') + (/[zZ]|[+]\d\d:?\d\d$/.test(text) ? '' : 'Z'));
    return isNaN(ms) ? null : ms;
  }

  function mapSeverity(value) {
    var s = cellText(value).toLowerCase();
    if (s === 'critical') return 'Critical';
    if (s === 'high') return 'High';
    if (s === 'medium') return 'Medium';
    if (s === 'low') return 'Low';
    if (s === 'informational' || s === 'info') return 'Informational';
    return null;
  }

  // New stays New, Active means analysts are working it, Closed uses the classification.
  function mapStatus(status, classification) {
    var s = cellText(status).toLowerCase();
    var c = cellText(classification).toLowerCase().replace(/[^a-z]/g, '');
    if (s === 'new') return { status: 'New', note: '' };
    if (s === 'active') return { status: 'Investigating', note: '' };
    if (s === 'closed') {
      if (c === 'truepositive' || c === 'benignpositive') return { status: 'Closed: True positive', note: '', verdict: 'True positive' };
      if (c === 'falsepositive') return { status: 'Closed: False positive', note: '', verdict: 'False positive' };
      return { status: 'Closed: False positive', note: 'unclassified', verdict: '' };
    }
    return null;
  }

  function splitList(value) {
    return cellText(value).replace(/[\[\]"]/g, '').split(/[,;|]/).map(function (s) { return s.trim(); }).filter(Boolean);
  }

  // Sentinel writes InitialAccess, MITRE writes Initial Access. Match both.
  function canonicalTactic(name) {
    var key = String(name).toLowerCase().replace(/[^a-z]/g, '');
    if (key === 'preattack') return 'Reconnaissance';
    for (var i = 0; i < TACTICS.length; i++) {
      if (TACTICS[i].toLowerCase().replace(/[^a-z]/g, '') === key) return TACTICS[i];
    }
    return '';
  }

  function extractTechniques(value) {
    var matches = cellText(value).match(/T\d{4}(?:\.\d{3})?/g) || [];
    var seen = {};
    return matches.filter(function (t) { if (seen[t]) return false; seen[t] = true; return true; });
  }

  function lookupTechnique(list, id) {
    if (!id || !Array.isArray(list)) return null;
    var parent = id.split('.')[0];
    var hit = null;
    list.forEach(function (t) { if (t.id === id) hit = t; });
    if (!hit) list.forEach(function (t) { if (!hit && t.id === parent) hit = t; });
    return hit;
  }

  function firstEntity(value) {
    var text = cellText(value);
    if (!text) return '';
    if (text.charAt(0) === '[' || text.charAt(0) === '{') {
      // Entities exported as JSON: use the first host, account or address name found.
      var found = (text.match(/"(?:HostName|Name|Address|FullName|AccountName)"\s*:\s*"([^"]+)"/) || [])[1];
      if (found) return found;
    }
    return text.split(/[;|]/)[0].trim();
  }

  function clip(text, max) {
    text = String(text || '');
    return text.length > max ? text.slice(0, max - 1) + '\u2026' : text;
  }

  function convertRow(get, opts, rowNumber) {
    var problems = [];
    var title = cellText(get('Title'));
    var number = cellText(get('IncidentNumber'));
    var created = parseTime(get('CreatedTime'));
    var severity = mapSeverity(get('Severity'));
    var status = mapStatus(get('Status'), get('Classification'));
    if (!title) problems.push('no Title');
    if (!number) problems.push('no IncidentNumber');
    if (created == null) problems.push('CreatedTime is not a date');
    if (problems.length) return { skip: 'Row ' + rowNumber + ': ' + problems.join(', ') };
    var warnings = [];
    if (!severity) { warnings.push('severity'); severity = 'Medium'; }
    if (!status) { warnings.push('status'); status = { status: 'New', note: '' }; }

    var techIds = extractTechniques(get('Techniques'));
    var tacticNames = splitList(get('Tactics')).map(canonicalTactic).filter(Boolean);
    var tech = null;
    for (var i = 0; i < techIds.length && !tech; i++) tech = lookupTechnique(opts.techniques, techIds[i]);
    var techniqueId = tech ? tech.id : (techIds[0] || '');
    var tactic = tacticNames[0] || (tech ? tech.tactic : '');
    var allTactics = tacticNames.slice();
    techIds.forEach(function (id) {
      var t = lookupTechnique(opts.techniques, id);
      if (t && allTactics.indexOf(t.tactic) < 0) allTactics.push(t.tactic);
    });
    if (!allTactics.length && tactic) allTactics.push(tactic);

    var firstMod = parseTime(get('FirstModifiedTime'));
    var triagedAt = status.status !== 'New' && firstMod != null && firstMod >= created ? firstMod : null;
    var source = cellText(get('ProviderName')) || cellText(get('ProductNames'));
    var products = cellText(get('ProductNames'));
    if (products && cellText(get('ProviderName')) && /^azure sentinel$|^microsoft sentinel$/i.test(cellText(get('ProviderName')))) {
      source = products.split(/[;,]/)[0].trim() || source;
    }

    return {
      alert: {
        id: 'SEN-' + number.replace(/[^A-Za-z0-9]/g, ''),
        title: clip(title, 200),
        source: clip(source || 'Microsoft Sentinel', 80),
        severity: severity,
        status: status.status,
        analyst: '',
        tactic: tactic,
        tacticsAll: allTactics,
        technique: techniqueId,
        techniqueName: tech ? tech.name : '',
        asset: clip(firstEntity(get('CompromisedEntity')), 120),
        ts: created,
        triagedAt: triagedAt,
        verdict: status.verdict || '',
        triageNotes: [],
        riskId: '',
        sample: false,
        imported: true
      },
      warnings: warnings,
      unclassified: status.note === 'unclassified'
    };
  }

  /*
   * parseExport(text, fileName, opts)
   * opts.techniques: optional list of {id, name, tactic} used to fill technique names and tactics.
   * Returns { ok, errors, missing, optionalMissing, alerts, stats, notes }.
   */
  function parseExport(text, fileName, opts) {
    opts = opts || {};
    var result = { ok: false, errors: [], missing: [], optionalMissing: [], alerts: [], notes: [], stats: { rows: 0, imported: 0, skipped: 0, duplicates: 0 } };
    text = String(text == null ? '' : text);
    if (!text.trim()) { result.errors.push('The file is empty.'); return result; }
    if (text.length > MAX_BYTES) { result.errors.push('The file is larger than 4 MB. Narrow the time range in the KQL query and export again.'); return result; }

    var headers = [];
    var records = [];
    var asJson = /\.json$/i.test(String(fileName || '')) || /^[\s\uFEFF]*[\[{]/.test(text);
    try {
      if (asJson) {
        var objects = parseJson(text);
        var seen = {};
        objects.forEach(function (o) { Object.keys(o).forEach(function (k) { if (!seen[k]) { seen[k] = true; headers.push(k); } }); });
        records = objects.map(function (o) { return headers.map(function (h) { return o[h]; }); });
      } else {
        var csv = parseCsv(text);
        if (csv.unterminatedQuote) result.notes.push('The file ends inside a quoted value, so the last row may be cut off.');
        if (!csv.rows.length) { result.errors.push('The file has no rows.'); return result; }
        headers = csv.rows[0];
        records = csv.rows.slice(1);
      }
    } catch (e) {
      result.errors.push(asJson ? 'The file is not valid JSON: ' + e.message : 'The file could not be read as CSV.');
      return result;
    }

    var map = mapHeaders(headers);
    COLUMNS.forEach(function (col) {
      if (map[col.name] === undefined) (col.required ? result.missing : result.optionalMissing).push(col.name);
    });
    if (result.missing.length) {
      result.errors.push('Missing required column' + (result.missing.length > 1 ? 's' : '') + ': ' + result.missing.join(', ') + '. Run the query in docs/sentinel-import.md and export again.');
      return result;
    }
    if (!records.length) { result.errors.push('The file has a header row but no incidents.'); return result; }
    if (records.length > MAX_ROWS) {
      result.errors.push('The file has ' + records.length + ' rows. The limit is ' + MAX_ROWS + '. Shorten the lookback in the KQL query and export again.');
      return result;
    }

    var ids = {};
    var counts = { severity: 0, status: 0, unclassified: 0 };
    records.forEach(function (rec, index) {
      result.stats.rows++;
      var get = function (name) { return map[name] === undefined ? '' : rec[map[name]]; };
      var out = convertRow(get, opts, index + 2);
      if (out.skip) {
        result.stats.skipped++;
        if (result.notes.length < 8) result.notes.push(out.skip + '. Skipped.');
        return;
      }
      if (ids[out.alert.id]) { result.stats.duplicates++; result.stats.skipped++; return; }
      ids[out.alert.id] = true;
      out.warnings.forEach(function (w) { counts[w]++; });
      if (out.unclassified) counts.unclassified++;
      result.alerts.push(out.alert);
    });
    result.stats.imported = result.alerts.length;
    if (result.stats.duplicates) result.notes.push(result.stats.duplicates + ' repeated incident number' + (result.stats.duplicates > 1 ? 's were' : ' was') + ' ignored.');
    if (counts.severity) result.notes.push(counts.severity + ' row' + (counts.severity > 1 ? 's' : '') + ' had an unknown severity and were set to Medium.');
    if (counts.status) result.notes.push(counts.status + ' row' + (counts.status > 1 ? 's' : '') + ' had an unknown status and were set to New.');
    if (counts.unclassified) result.notes.push(counts.unclassified + ' closed incident' + (counts.unclassified > 1 ? 's have' : ' has') + ' no classification and ' + (counts.unclassified > 1 ? 'are' : 'is') + ' shown as Closed: False positive.');
    if (!result.alerts.length) { result.errors.push('No usable incidents were found in the file.'); return result; }
    result.ok = true;
    return result;
  }

  /*
   * mergeIntoQueue(existing, incoming, protectedIds)
   * Sample alerts are replaced unless they were escalated (protectedIds). Manual alerts stay.
   * An incident that is already in the queue is refreshed from the file, and the analyst work
   * done in TRIAS (analyst, notes, verdict, linked risk, triage time, Escalated status) is kept.
   */
  function mergeIntoQueue(existing, incoming, protectedIds) {
    protectedIds = protectedIds || {};
    var byId = {};
    (existing || []).forEach(function (a) { if (a && a.id) byId[a.id] = a; });
    var removedSamples = 0;
    var kept = (existing || []).filter(function (a) {
      if (!a || !a.id) return false;
      if (a.sample && !protectedIds[a.id]) { removedSamples++; return false; }
      return !(a.imported && incoming.some(function (n) { return n.id === a.id; }));
    });
    var added = 0;
    var refreshed = 0;
    var fresh = incoming.map(function (alert) {
      var old = byId[alert.id];
      if (old && old.imported) {
        refreshed++;
        alert.analyst = old.analyst || '';
        alert.triageNotes = Array.isArray(old.triageNotes) ? old.triageNotes : [];
        alert.riskId = old.riskId || '';
        if (old.verdict) alert.verdict = old.verdict;
        if (old.triagedAt) alert.triagedAt = old.triagedAt;
        if (old.status === 'Escalated') alert.status = 'Escalated';
      } else {
        added++;
      }
      return alert;
    });
    return { queue: fresh.concat(kept), added: added, refreshed: refreshed, removedSamples: removedSamples };
  }

  return {
    MAX_BYTES: MAX_BYTES,
    MAX_ROWS: MAX_ROWS,
    COLUMNS: COLUMNS,
    TACTICS: TACTICS,
    parseCsv: parseCsv,
    parseJson: parseJson,
    parseExport: parseExport,
    mergeIntoQueue: mergeIntoQueue
  };
});
