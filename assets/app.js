(function () {
  'use strict';

  var SAMPLE_FILES = [
    '<!-- Synthetic AndroidManifest.xml + build.gradle audit sample -->',
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">',
    '  <uses-permission android:name="android.permission.FOREGROUND_SERVICE_LOCATION" />',
    '  <!-- geofencing foreground service sample -->',
    '  <uses-permission android:name="android.permission.READ_CONTACTS" />',
    '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />',
    '  <uses-permission android:name="android.permission.READ_CALL_LOG" />',
    '  <uses-permission android:name="android.permission.WRITE_CONTACTS" />',
    '  <uses-permission android:name="android.permission.ACCESS_LOCAL_NETWORK" />',
    '  <service android:name=".GeoFenceForegroundService" android:foregroundServiceType="location" />',
    '</manifest>',
    '',
    '// build.gradle.kts excerpt',
    'android {',
    '  defaultConfig {',
    '    targetSdk = 37',
    '    ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }',
    '  }',
    '}'
  ].join('\n');

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function redactSecrets(line) {
    return String(line || '')
      .replace(/\b(storePassword|keyPassword|apiKey|signingKey)\s*[:=]\s*["']?([^\s"',}]+)/gi, '$1=[REDACTED]')
      .replace(/\bAIza[0-9A-Za-z\-_]{20,}\b/g, 'AIza[REDACTED]')
      .replace(/\bBearer\s+[A-Za-z0-9._-]{12,}\b/gi, 'Bearer [REDACTED]');
  }

  function detectTargetSdk(text) {
    var m = String(text || '').match(/\btargetSdk(?:Version)?\s*(?:=|:|\s)\s*(\d{2})\b/);
    return m ? parseInt(m[1], 10) : null;
  }

  function scanOneFile(filename, content) {
    var findings = [];
    var text = String(content || '');
    var lines = text.split(/\r?\n/);
    var detectedSdk = detectTargetSdk(text);

    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      var lineNum = i + 1;
      var snippet = redactSecrets(raw.trim()).slice(0, 140);

      // 2027-01-27: Geofencing foreground service
      if (/FOREGROUND_SERVICE_LOCATION/i.test(raw) || (/geofenc/i.test(raw) && /foreground|service/i.test(raw))) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-01-27',
          severity: 'HIGH',
          rule: 'Geofencing disallowed as Foreground Service use case',
          snippet: snippet,
          remediation: 'Effective 2027-01-27: geofencing is no longer an approved foreground service use case. Migrate geofencing logic to the Android Geofence API.'
        });
      }

      // 2027-01-27: Contacts Permission (READ_CONTACTS)
      if (/\bREAD_CONTACTS\b/.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-01-27',
          severity: 'HIGH',
          rule: 'Contacts Permission Policy (Broad READ_CONTACTS)',
          snippet: snippet,
          remediation: 'Effective 2027-01-27: broad contacts access is restricted. If broad access is not required, migrate to Android Contact Picker. (Manage Contacts is due 2027-08-25, not Jan 27.)'
        });
      }

      // 2027-01-27: Location Permissions (API 37+ location button / Play Console declaration)
      if (/\bACCESS_FINE_LOCATION\b/.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-01-27',
          severity: (detectedSdk && detectedSdk >= 37) ? 'HIGH' : 'MEDIUM',
          rule: 'Location Permissions (Android 17 / API 37+ location button)',
          snippet: snippet,
          remediation: 'Effective 2027-01-27: apps targeting Android 17 (API 37+) must use Android location button for one-time or infrequent precise location. If core features require broader ACCESS_FINE_LOCATION, declare why location button or coarse location is insufficient in Play Console.'
        });
      }

      // 2027-01-27: READ_CALL_LOG
      if (/\bREAD_CALL_LOG\b/.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-01-27',
          severity: 'HIGH',
          rule: 'READ_CALL_LOG disallowed for phone account verification',
          snippet: snippet,
          remediation: 'Effective 2027-01-27: READ_CALL_LOG is no longer allowed for phone-call account verification. Remove it or switch to an approved verification flow.'
        });
      }

      // 2027-02-01: 16 KB page sizes (targetSdk >= 35 or native library hints)
      var sdkMatch = raw.match(/\btargetSdk(?:Version)?\s*(?:=|:|\s)\s*(\d{2})\b/);
      if (sdkMatch && parseInt(sdkMatch[1], 10) >= 35) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-02-01',
          severity: 'HIGH',
          rule: '16 KB Memory Page Sizes Required (targetSdk ' + sdkMatch[1] + ' >= 35)',
          snippet: snippet,
          remediation: 'Effective 2027-02-01: apps targeting Android 15 (API 35+) cannot publish updates without 16 KB memory page-size support. Static scanning cannot verify ELF alignment—check compiled .so binaries via APK Analyzer, readelf -l, or zipalign.'
        });
      } else if (/\b(ndk|jniLibs|externalNativeBuild|abiFilters|\.so\b)/i.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-02-01',
          severity: 'MEDIUM',
          rule: 'Native Library / NDK Detected — Verify 16 KB Alignment Manually',
          snippet: snippet,
          remediation: 'Cannot determine 16 KB compliance from filenames or Gradle config alone. Rebuild native dependencies with 16 KB alignment and verify compiled .so files before 2027-02-01 if targeting API 35+.'
        });
      }

      // 2027-08-25 (SEPARATED FROM JAN 27!): Local Network & Manage Contacts
      if (/\bACCESS_LOCAL_NETWORK\b|local[\s_-]*network[\s_-]*permission/i.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-08-25',
          severity: 'LOW',
          rule: 'Local Network Permission (Due 2027-08-25, NOT Jan 27)',
          snippet: snippet,
          remediation: 'Separated from the Jan 27 cliff: Google Play\'s Local Network Permission deadline is 2027-08-25. Track for Q3 2027.'
        });
      }

      if (/\bWRITE_CONTACTS\b|manage[\s_-]*contacts[\s_-]*permission/i.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          bucket: '2027-08-25',
          severity: 'LOW',
          rule: 'Manage Contacts Permission (Due 2027-08-25, NOT Jan 27)',
          snippet: snippet,
          remediation: 'Separated from the Jan 27 cliff: Manage Contacts Permission deadline is 2027-08-25, not 2027-01-27.'
        });
      }
    }
    return findings;
  }

  function scanFiles(entries) {
    var findings = [];
    (entries || []).forEach(function (e) {
      findings = findings.concat(scanOneFile(e.name || 'pasted-input', e.content || ''));
    });
    var jan27 = findings.filter(function (f) { return f.bucket === '2027-01-27'; }).length;
    var feb01 = findings.filter(function (f) { return f.bucket === '2027-02-01'; }).length;
    var aug25 = findings.filter(function (f) { return f.bucket === '2027-08-25'; }).length;
    return { findings: findings, counts: { total: findings.length, jan27: jan27, feb01: feb01, aug25: aug25 } };
  }

  function evaluateAccountProfile(profile) {
    var isIndividual = profile.accountType === 'individual';
    var outsideEeaUk = profile.distRegion === 'outside_eea_uk';
    var decl = profile.traderDecl || 'undeclared';
    var targetSdk = parseInt(profile.targetSdk, 10) || 35;

    var contactPublicOnMar1 = (decl === 'trader');
    var individualPhoneAddressPublic = isIndividual && contactPublicOnMar1;

    var summaryLevel = 'ok';
    var summaryText = '';
    if (decl === 'undeclared') {
      summaryLevel = 'warn';
      summaryText = 'Action required in Play Console by 2027-02-01: all active developer accounts must declare trader or non-trader regardless of distribution region. Failing to declare may block app updates or lead to global removal.' +
        (outsideEeaUk ? ' Because you do not distribute in the EEA or UK, you may declare as non-trader.' : '');
    } else if (decl === 'non_trader') {
      summaryLevel = 'ok';
      summaryText = 'Non-trader declaration selected: starting 2027-03-01, your contact details (including an individual developer\'s phone and address) will NOT be publicly displayed as trader details.' +
        (outsideEeaUk ? ' Developers not distributing in the EEA or UK are explicitly permitted to declare as non-trader.' : ' Confirm your EEA/UK distribution qualifies as non-trader in Play Console.');
    } else {
      summaryLevel = 'warn';
      summaryText = 'Trader declaration selected: starting 2027-03-01, Google Play will publicly display trader contact details to users.' +
        (isIndividual ? ' Because this is an individual account declared as a trader, phone and address will be shown publicly (this does NOT apply to non-trader individual accounts).' : ' Organization trader contact details will be shown publicly.');
    }

    var milestones = [
      {
        date: '2027-01-27',
        applies: targetSdk >= 37 ? 'Yes (incl. API 37+ location button)' : 'Yes (policy scope check)',
        detail: 'Geofencing disallowed as foreground service (use Geofence API); READ_CONTACTS restricted (use Contact Picker); READ_CALL_LOG disallowed for phone account verification; ongoing eligibility discounts (e.g., student plans) must disclose eligibility, verification method & post-eligibility price; API 37+ location button / Play Console declaration.'
      },
      {
        date: '2027-02-01',
        applies: targetSdk >= 35 ? 'Yes (16 KB + Trader Status)' : 'Trader Status required (16 KB applies once targeting API 35+)',
        detail: '1) Apps targeting Android 15 (API 35+) cannot publish updates without 16 KB memory page-size support. 2) All active Play Console accounts must declare trader or non-trader (undeclared accounts may face blocked updates or global removal).'
      },
      {
        date: '2027-03-01',
        applies: contactPublicOnMar1 ? 'Yes (Trader contact details shown)' : 'No public trader display (Non-trader)',
        detail: 'Only accounts declared as trader display contact details to users; individual accounts expose phone and address only when declared as trader.'
      },
      {
        date: '2027-08-25',
        applies: 'Separate Q3 milestone (NOT Jan 27)',
        detail: 'Local Network Permission and Manage Contacts Permission enforcement date is 2027-08-25 — intentionally separated from Jan 27.'
      }
    ];

    return {
      summaryLevel: summaryLevel,
      summaryText: summaryText,
      contactPublicOnMar1: contactPublicOnMar1,
      individualPhoneAddressPublic: individualPhoneAddressPublic,
      requires16KbOnFeb1: targetSdk >= 35,
      milestones: milestones
    };
  }

  function buildMarkdownReport(scanRes, profileRes) {
    var lines = [
      '# PlayGuard2027 — Offline Google Play 2027 Audit Report (Redacted)',
      '',
      '- **Generated locally (zero upload)**: ' + new Date().toISOString().slice(0, 10),
      '- **2027-01-27 Findings**: ' + scanRes.counts.jan27,
      '- **2027-02-01 (16 KB / API 35+) Findings**: ' + scanRes.counts.feb01,
      '- **2027-08-25 (Separated Q3) Findings**: ' + scanRes.counts.aug25,
      '- **Trader Status Summary**: ' + profileRes.summaryText,
      '',
      '> Scope note: Static Manifest/Gradle scanning cannot replace Play Console account declarations and cannot prove 16 KB ELF alignment from filenames alone.',
      '',
      '## Official Primary Sources',
      '- https://developer.android.com/distribute/play-policies',
      '- https://developer.android.com/guide/practices/page-sizes',
      '- https://support.google.com/googleplay/android-developer/answer/17594752?hl=en'
    ];
    return lines.join('\n');
  }

  function buildIcsCalendar() {
    return [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//PlayGuard2027//Offline Play Compliance Pack//EN',
      'CALSCALE:GREGORIAN',
      'BEGIN:VEVENT',
      'UID:plgd-20270127@playguard2027.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270127',
      'DTEND;VALUE=DATE:20270128',
      'SUMMARY:Google Play Jan 27 2027 Policy Deadlines (Geofencing, Contacts, Location API 37+, Call Log, Discounts)',
      'DESCRIPTION:Geofencing foreground service, Contacts Permission, Location API 37+ button/declaration, READ_CALL_LOG verification ban, and ongoing eligibility discount disclosures.',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'UID:plgd-20270201@playguard2027.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270201',
      'DTEND;VALUE=DATE:20270202',
      'SUMMARY:Google Play Feb 1 2027 Deadlines (16 KB Page Sizes API 35+ & Trader Status Declaration)',
      'DESCRIPTION:Apps targeting Android 15 (API 35+) must support 16 KB page sizes for updates; all active Play Console accounts must declare trader or non-trader.',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'UID:plgd-20270301@playguard2027.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270301',
      'DTEND;VALUE=DATE:20270302',
      'SUMMARY:Google Play Mar 1 2027 Trader Contact Display Begins (Traders Only)',
      'DESCRIPTION:Only accounts declared as trader display contact details to users.',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'UID:plgd-20270825@playguard2027.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270825',
      'DTEND;VALUE=DATE:20270826',
      'SUMMARY:Google Play Aug 25 2027 Deadlines (Local Network & Manage Contacts Permissions)',
      'DESCRIPTION:Local Network Permission and Manage Contacts Permission deadline (separate from Jan 27).',
      'END:VEVENT',
      'END:VCALENDAR',
      ''
    ].join('\r\n');
  }

  function downloadFile(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function initBrowser() {
    if (typeof document === 'undefined') return;
    var cfg = window.APP_CONFIG || {
      productName: 'PlayGuard2027',
      priceUsd: 19,
      priceProvisional: true,
      proPreunlocked: false,
      checkoutUrl: 'https://soldevtools.sell.app',
      unlockPrefix: 'PLGD-PRO-'
    };
    var aff = window.APP_AFFILIATES || { disclosure: '' };
    var el = function (id) { return document.getElementById(id); };

    var proUnlocked = Boolean(cfg.proPreunlocked);
    var storageKey = 'plgd_pro_unlocked_v1';
    try {
      if (window.localStorage && window.localStorage.getItem(storageKey) === '1') proUnlocked = true;
    } catch (_) {}

    if (el('affiliateDisclosure') && aff.disclosure) el('affiliateDisclosure').textContent = aff.disclosure;
    if (el('checkoutLink') && cfg.checkoutUrl) el('checkoutLink').href = cfg.checkoutUrl;
    if (el('proPriceBadge')) {
      el('proPriceBadge').textContent = 'Pro $' + cfg.priceUsd + ' one-time' + (cfg.priceProvisional ? ' (provisional)' : '');
    }

    function updateProUi() {
      var disabled = !proUnlocked;
      el('btnExportMd').disabled = disabled;
      el('btnExportJson').disabled = disabled;
      el('btnExportIcs').disabled = disabled;
      if (proUnlocked) {
        el('proStatus').textContent = 'Pro Offline Release Pack unlocked — redacted .md, .json, and 4-milestone 2027 .ics exports are ready.';
        if (el('proUnlockRow')) el('proUnlockRow').style.display = 'none';
      } else {
        el('proStatus').textContent = 'Enter unlock code (' + cfg.unlockPrefix + 'XXXX) to enable offline .md, .json, and .ics exports.';
      }
    }

    var uploadedFiles = [];
    var latest = null;

    function render() {
      var entries = uploadedFiles.slice();
      var pasted = el('codeInput').value;
      if (pasted.trim()) entries.unshift({ name: 'pasted-input', content: pasted });
      var scanRes = scanFiles(entries);

      el('scanKpiGrid').innerHTML =
        '<div class="kpi"><div class="label">2027-01-27 Policies</div><div class="val ' + (scanRes.counts.jan27 ? 'danger' : 'ok') + '">' + scanRes.counts.jan27 + '</div><div class="sub">Geofence, Contacts, Loc, Call Log</div></div>' +
        '<div class="kpi"><div class="label">2027-02-01 (16 KB)</div><div class="val ' + (scanRes.counts.feb01 ? 'warn' : 'ok') + '">' + scanRes.counts.feb01 + '</div><div class="sub">API 35+ / native binary check</div></div>' +
        '<div class="kpi"><div class="label">2027-08-25 (Q3)</div><div class="val ' + (scanRes.counts.aug25 ? 'info' : 'ok') + '">' + scanRes.counts.aug25 + '</div><div class="sub">Local Net / Manage Contacts</div></div>';

      if (!entries.length) {
        el('findingsBody').innerHTML = '<tr><td colspan="5" class="muted">Paste files or click "Load Sample Manifest + Gradle" to run the offline scan.</td></tr>';
      } else if (!scanRes.findings.length) {
        el('findingsBody').innerHTML = '<tr><td colspan="5" class="muted">Clean scan — 0 policy flags found in provided files.</td></tr>';
      } else {
        el('findingsBody').innerHTML = scanRes.findings.map(function (f) {
          var pill = f.bucket === '2027-01-27' ? 'billable' : (f.bucket === '2027-02-01' ? 'batch' : 'free');
          return '<tr>' +
            '<td class="mono">' + escapeHtml(f.file) + ':' + f.line + '</td>' +
            '<td><span class="pill ' + pill + '">' + escapeHtml(f.bucket) + '</span></td>' +
            '<td><strong>' + escapeHtml(f.rule) + '</strong></td>' +
            '<td class="mono">' + escapeHtml(f.snippet) + '</td>' +
            '<td>' + escapeHtml(f.remediation) + '</td>' +
          '</tr>';
        }).join('');
      }

      var profileRes = evaluateAccountProfile({
        accountType: el('accountType').value,
        distRegion: el('distRegion').value,
        traderDecl: el('traderDecl').value,
        targetSdk: el('targetSdkSelect').value
      });

      el('traderSummary').innerHTML = '<div class="alert ' + profileRes.summaryLevel + '"><strong>Play Console Trader Status Check:</strong> ' + escapeHtml(profileRes.summaryText) + '</div>';
      el('milestoneBody').innerHTML = profileRes.milestones.map(function (m) {
        return '<tr><td class="mono"><strong>' + escapeHtml(m.date) + '</strong></td><td>' + escapeHtml(m.applies) + '</td><td>' + escapeHtml(m.detail) + '</td></tr>';
      }).join('');

      latest = { scan: scanRes, profile: profileRes };
    }

    ['codeInput', 'accountType', 'distRegion', 'traderDecl', 'targetSdkSelect'].forEach(function (id) {
      var node = el(id);
      if (!node) return;
      node.addEventListener('input', render);
      node.addEventListener('change', render);
    });

    el('btnLoadSample').addEventListener('click', function () {
      el('codeInput').value = SAMPLE_FILES;
      render();
    });
    el('btnClearFiles').addEventListener('click', function () {
      el('codeInput').value = '';
      uploadedFiles = [];
      el('fileStatus').textContent = '';
      render();
    });
    el('fileInput').addEventListener('change', function (e) {
      var files = Array.prototype.slice.call(e.target.files || []);
      if (!files.length) return;
      uploadedFiles = [];
      var left = files.length;
      files.forEach(function (file) {
        var r = new FileReader();
        r.onload = function () {
          uploadedFiles.push({ name: file.name, content: String(r.result || '') });
          left--;
          if (left === 0) {
            el('fileStatus').textContent = 'Loaded ' + uploadedFiles.length + ' local file(s) (zero upload).';
            render();
          }
        };
        r.readAsText(file);
      });
    });

    el('btnUnlockPro').addEventListener('click', function () {
      var val = (el('unlockCode').value || '').trim().toUpperCase();
      var prefix = (cfg.unlockPrefix || 'PLGD-PRO-').toUpperCase();
      if (val.startsWith(prefix) && val.length >= prefix.length + 4) {
        proUnlocked = true;
        try { if (window.localStorage) window.localStorage.setItem(storageKey, '1'); } catch (_) {}
        updateProUi();
      } else {
        el('proStatus').textContent = 'Invalid code format. Expected ' + prefix + 'XXXX.';
      }
    });

    el('btnExportMd').addEventListener('click', function () {
      if (!proUnlocked || !latest) return;
      downloadFile('playguard2027-audit.md', buildMarkdownReport(latest.scan, latest.profile), 'text/markdown;charset=utf-8');
    });
    el('btnExportJson').addEventListener('click', function () {
      if (!proUnlocked || !latest) return;
      downloadFile('playguard2027-findings.json', JSON.stringify(latest, null, 2), 'application/json;charset=utf-8');
    });
    el('btnExportIcs').addEventListener('click', function () {
      if (!proUnlocked) return;
      downloadFile('google-play-2027-deadlines.ics', buildIcsCalendar(), 'text/calendar;charset=utf-8');
    });

    updateProUi();
    render();
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      redactSecrets: redactSecrets,
      scanFiles: scanFiles,
      evaluateAccountProfile: evaluateAccountProfile,
      buildMarkdownReport: buildMarkdownReport,
      buildIcsCalendar: buildIcsCalendar
    };
  } else {
    initBrowser();
  }
})();
