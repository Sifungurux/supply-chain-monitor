'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

const SAMPLE_STAGES = { stages: ['source', 'build', 'test', 'scan', 'sign', 'publish', 'deploy'] };

// GET /api/v1/stats is where the summary cards and the stage strip now
// get their numbers -- fleet-wide, from the server, because
// /api/v1/artifacts is paginated and counting one page of it produced
// cards that read as totals and meant "of these 50".
//
// These values are exactly what SAMPLE_ARTIFACTS below would have
// computed back when the dashboard counted them client-side, so the
// card and stage-pill assertions throughout this file are unchanged: 3
// artifacts, one scanning, one with an active CVE, one with active
// malware, and stages scan/build/unstaged one each.
//
// Note by_stage's EMPTY-STRING key for the unstaged artifact -- not
// "unassigned". The stage list is deployment configuration, so the API
// won't invent a name that could collide with a real stage; the
// "unassigned" label is the dashboard's own (see renderStages).
const SAMPLE_STATS = {
  total: 3,
  by_status: { scanned: 2, scanning: 1 },
  by_type: { image: 2, file: 1 },
  with_findings: { cve: 1, malware: 1, misconfiguration: 0, secret: 0, other: 0 },
  by_stage: { scan: 1, build: 1, '': 1 }
};

// statsFor builds a /api/v1/stats body for the handful of tests that
// supply their own one-artifact list instead of SAMPLE_ARTIFACTS. Only
// the bucket counts ever differ between them, so that's all it takes --
// what those tests are checking is that each card reads the bucket it
// claims to (the cards are positional, and swapping "With secrets" for
// "With misconfigurations" would be invisible if every bucket were 1).
function statsFor(buckets) {
  return {
    total: 1,
    by_status: { scanned: 1 },
    by_type: {},
    with_findings: Object.assign(
      { cve: 0, malware: 0, misconfiguration: 0, secret: 0, other: 0 },
      buckets
    ),
    by_stage: {}
  };
}

const SAMPLE_ARTIFACTS = [
  {
    id: 'a1',
    ref: 'alpine:3.19',
    type: 'image',
    status: 'scanned',
    current_stage: 'scan',
    digest: 'sha256:abc123',
    stage_history: [
      { stage: 'build', timestamp: '2026-07-19T10:00:00Z', note: 'CI job #1' },
      { stage: 'scan', timestamp: '2026-07-19T10:05:00Z' }
    ],
    cve_findings: [{ id: 'CVE-2024-1234', severity: 'high', title: 'openssl bug', source: 'trivy' }],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-19T09:00:00Z',
    updated_at: '2026-07-19T10:05:00Z',
    last_scan_at: '2026-07-19T10:05:00Z'
  },
  {
    id: 'a2',
    ref: '/tmp/suspicious.bin',
    type: 'file',
    status: 'scanned',
    current_stage: '',
    stage_history: [],
    cve_findings: [],
    malware_findings: [{ id: 'clamav-signature-match', severity: 'critical', title: 'Eicar-Test-Signature', source: 'clamav' }],
    last_scan_errors: [],
    created_at: '2026-07-19T09:00:00Z',
    updated_at: '2026-07-19T09:30:00Z'
  },
  {
    id: 'a3',
    ref: 'ghcr.io/example/app:latest',
    type: 'image',
    status: 'scanning',
    current_stage: 'build',
    stage_history: [],
    cve_findings: [],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-19T11:00:00Z',
    updated_at: '2026-07-19T11:00:00Z'
  }
];

// GET /api/v1/artifacts is paginated server-side: the dashboard asks
// for `?limit=50&offset=0` (plus any status/type filter) and reads a
// {total, artifacts} object rather than a bare array. These two helpers
// keep every mock below matching the real URL shape and returning the
// real body shape.
function isArtifactsList(url) {
  return /\/api\/v1\/artifacts(\?|$)/.test(url);
}

function artifactsPage(list) {
  return jsonResponse({ total: list.length, artifacts: list });
}

function jsonResponse(data) {
  return Promise.resolve({
    ok: true,
    status: 200,
    statusText: 'OK',
    json: () => Promise.resolve(data)
  });
}

function errorResponse(status, body) {
  return Promise.resolve({
    ok: false,
    status,
    statusText: 'Error',
    json: () => Promise.resolve(body)
  });
}

// Waits for loadAll()'s mocked-fetch chain (fetchJSON -> fetchJSON ->
// render, a handful of already-resolved promises, no real I/O) to
// finish, then some. The 20ms every call site here originally passed
// was tuned against a fast, idle dev machine -- it passed 18/18 locally
// in exactly that kind of environment, then failed on its first real
// GitHub Actions run with every early assertion seeing pre-render state
// ('', [], wrong status class), the signature of the assertion running
// before loadAll() finished rather than of anything actually wrong with
// the dashboard's own logic. Shared CI runners plus jsdom/V8 startup
// overhead inside a freshly started container can by themselves eat
// into a 20ms budget before the mocked promise chain even gets to run.
// Flushing the microtask queue a few times first (cheap, and directly
// targets "loadAll's own await chain hasn't settled yet") plus a floor
// under whatever ms a call site passes (some callers already asked for
// more than 20ms further down this file) makes this robust across
// environments instead of tuned to whichever machine last ran it.
async function tick(ms) {
  for (let i = 0; i < 10; i++) await Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, Math.max(ms, 150)));
}

function buildDom({ url, fetchImpl, beforeParseExtra }) {
  return new JSDOM(html, {
    url,
    runScripts: 'dangerously',
    // Deliberately NOT 'usable': that makes jsdom actually attempt real
    // network fetches for index.html's external <link>/<script src>
    // tags (the tabler-icons CDN stylesheet, env.js) in every one of
    // these ~18 windows. Neither is needed for what's under test --
    // window.SCM_CONFIG (what env.js sets in production) is injected
    // directly via beforeParseExtra below wherever a test needs it, and
    // the icon font is irrelevant to any assertion here. On a machine
    // with real, unrestricted internet access (unlike a locked-down
    // sandbox, where these just fail fast), 'usable' turned this into a
    // real cause of the whole test run hanging indefinitely: real
    // HTTPS/HTTP connections that can outlive dom.window.close() and
    // keep Node's event loop from ever going idle, so the process never
    // exits on its own.
    pretendToBeVisual: true,
    beforeParse(window) {
      // Injected before the inline <script> runs, so the very first
      // loadAll() call (fired immediately on page load) sees this mock
      // instead of making a real network request.
      window.fetch = fetchImpl;
      if (beforeParseExtra) beforeParseExtra(window);
    }
  });
}

// The regression this endpoint exists to fix: /api/v1/artifacts is
// paginated, so a card counted from the rows on screen was capped at
// the page size while reading like a fleet total. Here the store has
// 812 artifacts and the page holds one, with numbers deliberately
// unreachable by counting that page -- if any card or stage pill is
// still computed client-side it reads 0 or 1, never these.
test('summary cards and stage pills come from /api/v1/stats, not the page on screen', async () => {
  const onePage = [SAMPLE_ARTIFACTS[0]];
  const fleet = {
    total: 812,
    by_status: { scanned: 780, scanning: 29, failed: 3 },
    by_type: { image: 812 },
    with_findings: { cve: 214, malware: 2, misconfiguration: 61, secret: 4, other: 33 },
    by_stage: { build: 300, scan: 402, '': 110 }
  };

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(fleet);
      if (isArtifactsList(url)) return artifactsPage(onePage);
      return errorResponse(404, { error: 'not found' });
    }
  });

  await tick(20);
  const doc = dom.window.document;

  const cardNumbers = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  // total, scanning, cve, malware, other, misconfiguration, secret,
  // then failed -- the card order is positional, so this also pins each
  // card to the bucket it's labelled with. "Failed scans" is last
  // because this fleet has failures (3); it is omitted entirely when
  // there are none.
  assert.deepEqual(cardNumbers, ['812', '29', '214', '2', '33', '61', '4', '3']);

  // Stage pills read by_stage, and the empty-string key becomes the
  // "unassigned" pill -- the API won't name that bucket itself, because
  // the stage list is deployment config and any name it invented could
  // collide with a real stage.
  const pills = [...doc.querySelectorAll('#stages .stage-pill')].map((p) => p.textContent);
  assert.ok(pills.includes('build300'), `expected a build pill of 300, got ${pills}`);
  assert.ok(pills.includes('scan402'), `expected a scan pill of 402, got ${pills}`);
  assert.ok(pills.includes('unassigned110'), `expected an unassigned pill of 110, got ${pills}`);
  // A configured stage nothing has reached is absent from by_stage
  // entirely, and must render as 0 rather than undefined.
  assert.ok(pills.includes('deploy0'), `expected a deploy pill of 0, got ${pills}`);

  // The table still shows only what the page actually contains -- the
  // cards being fleet-wide is exactly the point, but the rows are not.
  assert.equal(doc.querySelectorAll('#artifact-rows tr[data-id]').length, 1);

  dom.window.close();
});

test('renders artifact rows, summary cards, and stage pills from a live API response', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });

  await tick(20);
  const doc = dom.window.document;

  const cardNumbers = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  // total, scanning, with CVEs, with malware, with other findings, with
  // misconfigurations, with secrets
  assert.deepEqual(cardNumbers, ['3', '1', '1', '1', '0', '0', '0']);

  const stageText = doc.getElementById('stages').textContent;
  for (const s of SAMPLE_STAGES.stages) assert.match(stageText, new RegExp(s));
  assert.match(stageText, /unassigned/);

  const rows = doc.querySelectorAll('#artifact-rows tr[data-id]');
  assert.equal(rows.length, 3);

  assert.equal(doc.getElementById('status').className, '');
  assert.match(doc.getElementById('status').textContent, /Connected/);

  dom.window.close();
});

test('Details navigates to the artifact detail page with last-scan/digest/CVE/malware metadata, and Back returns to the list', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.getElementById('detail-view').hidden, true, 'detail page starts hidden');

  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  assert.equal(doc.getElementById('detail-view').hidden, false, 'Details opens the detail page');
  assert.equal(doc.getElementById('list-view').hidden, true, 'the list hides while on the detail page');
  assert.equal(dom.window.location.hash, '#/artifacts/a1', 'the detail page is bookmarkable');

  const body = doc.getElementById('detail-body').innerHTML;
  assert.match(body, /Last scan/);
  assert.match(body, /sha256:abc123/, 'a1 has a resolved digest');
  assert.match(body, /openssl bug/);
  assert.match(body, /Not set/, 'a1 has no maintainer configured');
  assert.match(
    body,
    /href="https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-2024-1234"/,
    'a real CVE id gets a Read more link to NVD'
  );

  doc.querySelector('button[data-action="back"]').click();
  assert.equal(doc.getElementById('detail-view').hidden, true, 'Back closes the detail page');
  assert.equal(doc.getElementById('list-view').hidden, false, 'Back shows the list again');

  // a3 has no digest and no last_scan_at (still "scanning") -- the
  // unresolved/not-yet-scanned branch of the same page.
  doc.querySelector('button[data-action="toggle"][data-id="a3"]').click();
  const a3Body = doc.getElementById('detail-body').innerHTML;
  assert.match(a3Body, /not resolved/);
  assert.match(a3Body, /Not yet scanned/);

  // a2's only finding is malware (id "clamav-signature-match", not a
  // real CVE) -- it must not get an NVD link. Malware findings live
  // under their own tab (a fresh artifact id resets the tab to CVE), so
  // switch to it first.
  doc.querySelector('button[data-action="toggle"][data-id="a2"]').click();
  doc.querySelector('button[data-action="tab"][data-bucket="malware_findings"]').click();
  const a2Body = doc.getElementById('detail-body').innerHTML;
  assert.doesNotMatch(a2Body, /nvd\.nist\.gov/, 'a non-CVE finding id gets no Read more link');

  dom.window.close();
});

test('a bookmarked detail URL resolves once the artifact list loads, and an unknown id shows a not-found state', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.getElementById('detail-view').hidden, false, 'a hash-based URL opens straight to the detail page');
  assert.match(doc.getElementById('detail-body').innerHTML, /alpine:3\.19/);

  // Simulates the user editing the URL (or a browser back/forward) to
  // an id that isn't in state.artifacts -- must not render nothing.
  dom.window.location.hash = '#/artifacts/does-not-exist';
  await tick(20);
  assert.match(
    doc.getElementById('detail-body').innerHTML,
    /Artifact not found/,
    'a deleted or bad id gets a real empty state, not a blank page'
  );

  dom.window.close();
});

test('the detail page shows a download button only for documents that have actually been captured', async () => {
  const artifacts = [
    { id: 'd1', ref: 'alpine:3.19', type: 'image', status: 'scanned', current_stage: 'scan',
      cve_findings: [], malware_findings: [], created_at: '2026-07-19T09:00:00Z', updated_at: '2026-07-19T10:05:00Z',
      has_sbom: true, has_sarif: true },
    { id: 'd2', ref: 'busybox:latest', type: 'image', status: 'scanned', current_stage: 'scan',
      cve_findings: [], malware_findings: [], created_at: '2026-07-19T09:00:00Z', updated_at: '2026-07-19T09:30:00Z' }
  ];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(artifacts);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="d1"]').click();
  const d1Body = doc.getElementById('detail-body').innerHTML;
  assert.match(d1Body, /Download SBOM/);
  assert.match(d1Body, /Download SARIF report/);

  doc.querySelector('button[data-action="toggle"][data-id="d2"]').click();
  const d2Body = doc.getElementById('detail-body').innerHTML;
  assert.doesNotMatch(d2Body, /Download SBOM/);
  assert.doesNotMatch(d2Body, /Download SARIF report/);
  assert.match(d2Body, /Not yet generated/);

  dom.window.close();
});

test('clicking a document download button fetches it via the proxy and triggers a save, sending no key of its own', async () => {
  const artifacts = [
    { id: 'd1', ref: 'alpine:3.19', type: 'image', status: 'scanned', current_stage: 'scan',
      cve_findings: [], malware_findings: [], created_at: '2026-07-19T09:00:00Z', updated_at: '2026-07-19T10:05:00Z',
      has_sbom: true }
  ];
  let capturedRequest = null;
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(artifacts);
      if (url.endsWith('/api/v1/artifacts/d1/documents/sbom')) {
        capturedRequest = { url, headers: (opts && opts.headers) || {} };
        return Promise.resolve({
          ok: true,
          status: 200,
          blob: () => Promise.resolve(new dom.window.Blob(['{"bomFormat":"CycloneDX"}'], { type: 'application/vnd.cyclonedx+json' }))
        });
      }
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      // No apiKey: the browser holds none (report S1); the dashboard's
      // nginx attaches Authorization when proxying /dash-api.
      window.SCM_CONFIG = { apiBase: '' };
      // jsdom has no createObjectURL/revokeObjectURL (confirmed against
      // this project's pinned jsdom version) -- stubbed here the same
      // way env.js/SCM_CONFIG is injected above, so the download path
      // itself is exercised without needing a real browser for this
      // part. The click-triggers-an-actual-file-save behavior this
      // enables in a real browser still needs live verification (see
      // this test's own title) -- jsdom can't observe an OS-level save
      // dialog either way.
      let created = 0, revoked = 0;
      window.URL.createObjectURL = () => { created++; return 'blob:stub-url'; };
      window.URL.revokeObjectURL = () => { revoked++; };
      window.__objectUrlCounts = () => ({ created, revoked });
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="d1"]').click();
  doc.querySelector('button[data-action="download-sbom"][data-id="d1"]').click();
  await tick(20);

  if (!capturedRequest) throw new Error('expected the sbom document endpoint to be fetched');
  // Was "must send the API key". The browser no longer has one, so the
  // assertion inverts: it must send NO Authorization and let the proxy
  // add it. The fetch+objectURL path is still what's used (rather than
  // a plain <a href>), which is what the object-URL assertions below
  // pin.
  assert.ok(!capturedRequest.headers['Authorization'], 'browser must not send a key it does not hold');

  const counts = dom.window.__objectUrlCounts();
  assert.equal(counts.created, 1, 'expected exactly one object URL created for the download');
  assert.equal(counts.revoked, 1, 'expected the object URL to be revoked after triggering the save');

  dom.window.close();
});

// Search is a SERVER filter now. These three tests used to drive the
// old client-side matchesSearch, which re-filtered the rows already
// fetched -- so searching for something on page 4 while sitting on
// page 1 found nothing, and the page carried a note apologising for it.
//
// Note a deliberate narrowing: the box no longer matches finding ids or
// titles. The server searches ref, digest, maintainer team/email and
// current stage. Searching by CVE id has its own box, wired to
// /api/v1/findings, which searches every artifact rather than a page.
test('typing in the search box sends ?q= to the server, debounced, and resets to the first page', async () => {
  const requests = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) {
        requests.push(url);
        // The server answers with the match; the page must render
        // exactly what it is given rather than re-filtering it.
        if (url.includes('q=alpine')) return artifactsPage([SAMPLE_ARTIFACTS[0]]);
        // total far larger than the page, so Next is enabled and the
        // page-reset assertion below is not vacuous -- with a total of
        // 3 there is no page 2 to be on, and offset would already be 0.
        return jsonResponse({ total: 500, artifacts: SAMPLE_ARTIFACTS });
      }
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const search = doc.getElementById('search-input');
  const idsShown = () => [...doc.querySelectorAll('#artifact-rows tr[data-id]')].map((tr) => tr.dataset.id);

  // Move off page 1 first, so the reset is observable at all.
  const next = doc.getElementById('page-next');
  assert.equal(next.disabled, false, 'Next must be enabled for this test to mean anything');
  next.click();
  await tick(20);
  assert.match(requests[requests.length - 1], /offset=(?!0\b)\d+/, 'we are genuinely off page 1 now');

  const before = requests.length;
  for (const value of ['a', 'al', 'alp', 'alpi', 'alpin', 'alpine']) {
    search.value = value;
    search.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  }

  // Nothing has gone out yet -- that is the debounce.
  assert.equal(requests.length, before, 'six keystrokes fired no request before the debounce elapsed');

  await tick(400);
  const sent = requests.slice(before);
  assert.equal(sent.length, 1, `six keystrokes should collapse into one request, got ${sent.length}`);
  assert.match(sent[0], /q=alpine/, 'the request carries the search text');
  assert.match(sent[0], /offset=0/, 'searching resets to the first page');

  assert.deepEqual(idsShown(), ['a1'], 'the page renders exactly what the server returned');

  dom.window.close();
});

// The server's answer is the answer. A page that re-filtered it would
// reintroduce the old bug in a subtler form: rows dropping out of a
// result the server said matched.
test('the table renders the server result verbatim, without re-filtering it', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      // Deliberately returns rows that do NOT contain the search text
      // anywhere the old client-side filter would have looked.
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const search = doc.getElementById('search-input');
  search.value = 'matches-nothing-locally';
  search.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  await tick(400);

  const ids = [...doc.querySelectorAll('#artifact-rows tr[data-id]')].map((tr) => tr.dataset.id);
  assert.deepEqual(ids, ['a3', 'a1', 'a2'], 'every row the server returned is shown');
  dom.window.close();
});

test('an empty search result shows a message without the old "another page" caveat', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) {
        return url.includes('q=') ? artifactsPage([]) : artifactsPage(SAMPLE_ARTIFACTS);
      }
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const search = doc.getElementById('search-input');
  search.value = 'no-such-artifact';
  search.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  await tick(400);

  const rows = doc.getElementById('artifact-rows').textContent;
  assert.match(rows, /Nothing matches/, 'the empty state names the search');
  assert.match(rows, /no-such-artifact/, 'and quotes what was searched for');
  assert.doesNotMatch(rows, /another page/, 'the page-scoped caveat is gone -- search covers every artifact now');
  dom.window.close();
});

// The caveat itself is gone from the page entirely.
test('the search-note caveat about "this page only" no longer exists', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const note = doc.getElementById('search-note');
  assert.doesNotMatch(note.textContent, /only looks at the artifacts on this page/);
  assert.equal(note.hidden, true, 'with no picker active the note is hidden rather than empty-but-present');
  dom.window.close();
});


test('editing maintainer on the detail page POSTs to the maintainer endpoint and updates the display', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, method: (opts && opts.method) || 'GET', body: opts && opts.body });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      if (url.endsWith('/a1/maintainer') && opts && opts.method === 'POST') {
        const sent = JSON.parse(opts.body);
        return jsonResponse({ ...SAMPLE_ARTIFACTS[0], maintainer_team: sent.team, maintainer_email: sent.email });
      }
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  assert.match(doc.getElementById('detail-body').innerHTML, /Not set/);

  const editBox = doc.getElementById('maintainer-edit');
  assert.equal(editBox.hidden, true, 'edit form starts hidden');
  doc.querySelector('button[data-action="edit-maintainer"]').click();
  assert.equal(editBox.hidden, false, 'Edit reveals the form');

  doc.getElementById('maintainer-edit-team').value = 'platform-security';
  doc.getElementById('maintainer-edit-email').value = 'platform-security@example.com';
  doc.querySelector('button[data-action="save-maintainer"]').click();
  await tick(20);

  const postCall = calls.find((c) => c.method === 'POST' && c.url.endsWith('/a1/maintainer'));
  assert.ok(postCall, 'expected a POST to the maintainer endpoint');
  const sentBody = JSON.parse(postCall.body);
  assert.equal(sentBody.team, 'platform-security');
  assert.equal(sentBody.email, 'platform-security@example.com');

  const bodyAfter = doc.getElementById('detail-body').innerHTML;
  assert.match(bodyAfter, /platform-security/);
  assert.match(bodyAfter, /platform-security@example\.com/);

  dom.window.close();
});

test('shows an empty-state row, not a blank table, when there are no artifacts', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.match(doc.getElementById('artifact-rows').textContent, /No artifacts yet/);
  // The register link is hidden by default (no SCM_CONFIG) -- the
  // empty state must not point at a link that isn't there.
  assert.doesNotMatch(doc.getElementById('artifact-rows').textContent, /Register one above/);
  dom.window.close();
});

test('the empty-state row points at "Register one above" only when the register link is enabled', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowManualRegistration: 'true', allowWrites: 'true' };
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.match(doc.getElementById('artifact-rows').textContent, /Register one above/);
  dom.window.close();
});

test('surfaces a visible connection error instead of silently showing nothing', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl() {
      return Promise.reject(new Error('connect ECONNREFUSED'));
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const status = doc.getElementById('status');
  assert.equal(status.className, 'error');
  assert.match(status.textContent, /Couldn't reach/);
  dom.window.close();
});

test("defaults the API base to the same-origin /dash-api proxy", async () => {
  // Was the dashboard's own host on :30300 -- a direct, keyed call to
  // monitor-api. The browser no longer holds a key (report S1), so the
  // default is now the same-origin path the dashboard's own nginx
  // serves, which attaches Authorization server-side.
  //
  // The older regression this replaces still matters and is still
  // covered: the default must never be a hardcoded "localhost", which
  // broke the colima runtime outright. A relative path satisfies that
  // by construction.
  const dom = buildDom({
    url: 'http://192.168.64.12:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const apiInput = dom.window.document.getElementById('api-base');
  assert.equal(apiInput.value, '/dash-api');
  dom.window.close();
});

test('escapes user-supplied artifact data before it reaches innerHTML', async () => {
  const malicious = [{
    id: 'a1',
    ref: '<img src=x onerror=alert(1)>',
    type: 'file',
    status: 'registered',
    current_stage: '',
    stage_history: [],
    cve_findings: [],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-19T09:00:00Z',
    updated_at: '2026-07-19T09:00:00Z'
  }];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(malicious);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.querySelectorAll('#artifact-rows img').length, 0, 'the <img> tag must not have been parsed as a real element');
  assert.match(doc.getElementById('artifact-rows').innerHTML, /&lt;img/);
  dom.window.close();
});

test('renders SARIF/other findings in their own count column and detail section', async () => {
  const withOther = [{
    id: 'a4',
    ref: '/tmp/results.sarif',
    type: 'sarif',
    status: 'scanned',
    current_stage: '',
    stage_history: [],
    cve_findings: [],
    malware_findings: [],
    other_findings: [{ id: 'no-hardcoded-secret', severity: 'high', title: 'Hardcoded secret detected', source: 'sarif' }],
    last_scan_errors: [],
    created_at: '2026-07-19T09:00:00Z',
    updated_at: '2026-07-19T09:00:00Z'
  }];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(statsFor({ other: 1 }));
      if (isArtifactsList(url)) return artifactsPage(withOther);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  // "With other findings" card should count this artifact.
  const cardNumbers = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  assert.equal(cardNumbers[4], '1');

  // Open the detail page and check the finding renders under its own
  // "Other" tab, not folded into the CVE tab.
  doc.querySelector('button[data-action="toggle"][data-id="a4"]').click();
  doc.querySelector('button[data-action="tab"][data-bucket="other_findings"]').click();
  const detailHtml = doc.getElementById('detail-body').innerHTML;
  assert.match(detailHtml, /Hardcoded secret detected/);

  dom.window.close();
});

test('renders misconfiguration and secret findings in their own count columns and detail sections', async () => {
  const withMisconfigAndSecret = [{
    id: 'a7',
    ref: '/tmp/results.sarif',
    type: 'sarif',
    status: 'scanned',
    current_stage: '',
    stage_history: [],
    cve_findings: [],
    malware_findings: [],
    misconfiguration_findings: [{ id: 'AVD-AWS-0001', severity: 'medium', title: 'S3 bucket is public', source: 'sarif' }],
    secret_findings: [{ id: 'aws-access-key', severity: 'critical', title: 'AWS access key committed', source: 'sarif' }],
    other_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-19T09:00:00Z',
    updated_at: '2026-07-19T09:00:00Z'
  }];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(statsFor({ misconfiguration: 1, secret: 1 }));
      if (isArtifactsList(url)) return artifactsPage(withMisconfigAndSecret);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  // "With misconfigurations" and "With secrets" cards -- appended after
  // the original five, at indices 5 and 6.
  const cardNumbers = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  assert.equal(cardNumbers[5], '1', 'With misconfigurations');
  assert.equal(cardNumbers[6], '1', 'With secrets');

  const row = doc.querySelector('#artifact-rows tr[data-id="a7"]');
  // Ref, Type, Status, Stage, CVEs, Malware, Misconfig, Secrets, Other
  assert.equal(row.querySelector('td:nth-child(7)').textContent.trim(), '1', 'Misconfig count column');
  assert.equal(row.querySelector('td:nth-child(8)').textContent.trim(), '1', 'Secrets count column');
  assert.equal(row.querySelector('td:nth-child(9)').textContent.trim(), '0', 'Other count column');

  doc.querySelector('button[data-action="toggle"][data-id="a7"]').click();
  doc.querySelector('button[data-action="tab"][data-bucket="misconfiguration_findings"]').click();
  assert.match(doc.getElementById('detail-body').innerHTML, /S3 bucket is public/);

  doc.querySelector('button[data-action="tab"][data-bucket="secret_findings"]').click();
  assert.match(doc.getElementById('detail-body').innerHTML, /AWS access key committed/);

  dom.window.close();
});

test('a fixed finding shows a Fixed badge, dims, and drops out of open-finding counts', async () => {
  const withFixed = [{
    id: 'a5',
    ref: 'alpine:3.19',
    type: 'image',
    status: 'scanned',
    current_stage: 'scan',
    stage_history: [],
    cve_findings: [
      {
        id: 'CVE-2024-5555',
        severity: 'high',
        title: 'now patched',
        source: 'trivy',
        status: 'fixed',
        first_seen_at: '2026-07-01T00:00:00Z',
        resolved_at: '2026-07-19T10:00:00Z'
      }
    ],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-01T00:00:00Z',
    updated_at: '2026-07-19T10:00:00Z'
  }];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      // cve: 0 -- excluding fixed findings from this count is the
      // SERVER's job now (see TestStats_SuppressedFindingsDoNotCount in
      // internal/api/stats_test.go). What's still this dashboard's job,
      // and what the rest of this test checks, is the per-row column
      // and the detail page: those read the artifact's own findings
      // array and filter it client-side via openFindings.
      if (url.endsWith('/api/v1/stats')) return jsonResponse(statsFor({}));
      if (isArtifactsList(url)) return artifactsPage(withFixed);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  // "With CVEs" card must not count an artifact whose only CVE is fixed.
  const cardNumbers = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  assert.equal(cardNumbers[2], '0', 'a fixed-only CVE should not count toward "With CVEs"');

  // The table's own CVE count column must likewise read 0, not 1.
  const cveCountCell = doc.querySelector('#artifact-rows tr[data-id="a5"] td:nth-child(5)');
  assert.equal(cveCountCell.textContent.trim(), '0');

  doc.querySelector('button[data-action="toggle"][data-id="a5"]').click();
  const detailHtml = doc.getElementById('detail-body').innerHTML;
  assert.match(detailHtml, /now patched/);
  assert.match(detailHtml, /Fixed/);
  assert.match(detailHtml, /finding-fixed/);

  dom.window.close();
});

test('a VEX-suppressed finding shows a "VEX: not affected" badge, dims, and drops out of open-finding counts', async () => {
  const withSuppressed = [{
    id: 'a11',
    ref: 'alpine:3.19',
    type: 'image',
    status: 'scanned',
    current_stage: 'scan',
    stage_history: [],
    cve_findings: [
      {
        id: 'CVE-2024-6666',
        severity: 'critical',
        title: 'openssl overflow',
        source: 'trivy',
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
        first_seen_at: '2026-07-01T00:00:00Z'
      }
    ],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-01T00:00:00Z',
    updated_at: '2026-07-19T10:00:00Z'
  }];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      // cve: 0 for the same reason as the fixed-finding test above:
      // the card is server-computed now, the badge and the per-row
      // column below are not.
      if (url.endsWith('/api/v1/stats')) return jsonResponse(statsFor({}));
      if (isArtifactsList(url)) return artifactsPage(withSuppressed);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  // The whole point of VEX: a finding somebody has formally assessed as
  // not applying here stops inflating the numbers.
  const cardNumbers = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  assert.equal(cardNumbers[2], '0', 'a VEX-suppressed CVE should not count toward "With CVEs"');

  const cveCountCell = doc.querySelector('#artifact-rows tr[data-id="a11"] td:nth-child(5)');
  assert.equal(cveCountCell.textContent.trim(), '0');

  // ...but it stays visible on the detail page, badged and dimmed, with
  // the justification available as a tooltip.
  doc.querySelector('button[data-action="toggle"][data-id="a11"]').click();
  const detailHtml = doc.getElementById('detail-body').innerHTML;
  assert.match(detailHtml, /openssl overflow/);
  assert.match(detailHtml, /VEX: not affected/);
  assert.match(detailHtml, /finding-fixed/);
  assert.match(detailHtml, /vulnerable_code_not_in_execute_path/);
  assert.doesNotMatch(detailHtml, /badge-accent">New/, 'a suppressed finding is never "New"');

  dom.window.close();
});

// acceptedArtifact builds a one-CVE artifact whose finding carries a
// risk acceptance expiring at `until`. Dates are computed from the
// wall clock rather than hardcoded, because the behaviour under test IS
// the comparison against now -- a fixed date would silently flip from
// "in force" to "expired" as it aged, which is the same trap the Go
// tests document.
function acceptedArtifact(until) {
  return [{
    id: 'a12',
    ref: 'alpine:3.19',
    type: 'image',
    status: 'scanned',
    current_stage: 'scan',
    stage_history: [],
    cve_findings: [
      {
        id: 'CVE-2024-7777',
        severity: 'critical',
        title: 'openssl overflow',
        source: 'trivy',
        // Still OPEN. An acceptance concedes the finding is real -- it
        // does not rewrite the status the way a VEX statement does,
        // which is exactly why the badge cannot be another branch of
        // the status chain.
        status: 'open',
        first_seen_at: '2026-07-01T00:00:00Z',
        accepted_until: until,
        accepted_by: 'security-team',
        acceptance_reason: 'no upstream fix yet; mitigated by network policy'
      }
    ],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-07-01T00:00:00Z',
    updated_at: '2026-07-19T10:00:00Z'
  }];
}

function domForAccepted(until) {
  return buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      // The card is server-computed (Finding.IsActive already excludes
      // an accepted finding); the per-row column and the detail page
      // below are this dashboard's own job.
      if (url.endsWith('/api/v1/stats')) return jsonResponse(statsFor({}));
      if (isArtifactsList(url)) return artifactsPage(acceptedArtifact(until));
      return errorResponse(404, {});
    }
  });
}

test('an accepted finding shows an "Accepted until" badge, dims, and drops out of open-finding counts', async () => {
  const until = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
  const dom = domForAccepted(until);

  await tick(20);
  const doc = dom.window.document;

  // The point of the feature: a finding somebody has formally decided
  // to live with stops inflating the numbers -- and these must agree
  // with the server's, which already excludes it.
  const cveCountCell = doc.querySelector('#artifact-rows tr[data-id="a12"] td:nth-child(5)');
  assert.equal(cveCountCell.textContent.trim(), '0', 'an accepted CVE is still being counted');

  // ...but stays visible on the detail page, badged and dimmed, with
  // the reason and the accepter in the tooltip.
  doc.querySelector('button[data-action="toggle"][data-id="a12"]').click();
  const detailHtml = doc.getElementById('detail-body').innerHTML;
  assert.match(detailHtml, /openssl overflow/);
  assert.match(detailHtml, /Accepted until/);
  assert.match(detailHtml, /finding-fixed/);
  assert.match(detailHtml, /no upstream fix yet/);
  assert.match(detailHtml, /accepted by security-team/);

  dom.window.close();
});

// The half that a truthiness check on accepted_until would fail: an
// acceptance EXPIRES, and a lapsed one reading as a clean bill of
// health is the failure this whole feature exists to avoid. The
// expired dates stay on the finding as history, so "present" and "in
// force" are genuinely different states here.
test('an EXPIRED acceptance counts again and loses its badge', async () => {
  const until = new Date(Date.now() - 1000).toISOString();
  const dom = domForAccepted(until);

  await tick(20);
  const doc = dom.window.document;

  const cveCountCell = doc.querySelector('#artifact-rows tr[data-id="a12"] td:nth-child(5)');
  assert.equal(cveCountCell.textContent.trim(), '1', 'an expired acceptance still suppressed the finding');

  doc.querySelector('button[data-action="toggle"][data-id="a12"]').click();
  const detailHtml = doc.getElementById('detail-body').innerHTML;
  assert.match(detailHtml, /openssl overflow/);
  assert.doesNotMatch(detailHtml, /Accepted until/, 'an expired acceptance still claims to be suppressing');
  assert.doesNotMatch(detailHtml, /finding-fixed/, 'an expired acceptance still dims the finding');

  dom.window.close();
});

test('the component box queries /api/v1/components and lists every artifact containing that purl', async () => {
  const PURL = 'pkg:apk/alpine/openssl@3.1.4-r5';
  const containing = [SAMPLE_ARTIFACTS[0], SAMPLE_ARTIFACTS[2]];
  const componentRequests = [];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components') !== -1) {
        componentRequests.push(url);
        // The endpoint answers with a bare array, not a {total,
        // artifacts} page -- see internal/api/components.go.
        return jsonResponse(url.indexOf(encodeURIComponent(PURL)) !== -1 ? containing : []);
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.querySelectorAll('#artifact-rows tr').length, 3, 'starts on the normal paginated list');

  const box = doc.getElementById('component-input');
  box.value = PURL;
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  assert.equal(componentRequests.length, 1, 'one request per query, not one per keystroke');
  assert.match(componentRequests[0], /\/api\/v1\/components\?purl=/);
  assert.match(componentRequests[0], new RegExp(encodeURIComponent(PURL).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')),
    'the purl must be percent-encoded — it contains "/", "@" and often "?"');

  const ids = [...doc.querySelectorAll('#artifact-rows tr')].map((tr) => tr.dataset.id);
  assert.deepEqual(ids.sort(), ['a1', 'a3'], 'only the artifacts whose SBOM lists the component');
  assert.match(doc.getElementById('search-note').textContent, /every artifact whose SBOM lists/);
  assert.match(doc.getElementById('page-range').textContent, /2 artifacts contain this component/);
  assert.equal(doc.getElementById('page-next').disabled, true, 'a component answer is complete — nothing to page to');

  // The "Artifacts" card means "how many artifacts are there", not "how
  // many matched" -- the match count belongs in the pager line above,
  // and narrowing to 2 of 3 must not make the fleet look like it shrank.
  const artifactsCard = doc.querySelector('#cards .n').textContent;
  assert.equal(artifactsCard, '3', 'the fleet-total card must not be overwritten by the match count');

  // The component endpoint takes no status/type filter, so leaving the
  // selects live would let them display a selection that changes nothing.
  assert.equal(doc.getElementById('filter-status').disabled, true);
  assert.equal(doc.getElementById('filter-type').disabled, true);

  // The 10s poll re-renders from state: a search that only touched the
  // DOM would be wiped by the next tick, so prove it survives one.
  dom.window.document.getElementById('refresh').click();
  await tick(20);
  assert.deepEqual([...doc.querySelectorAll('#artifact-rows tr')].map((tr) => tr.dataset.id).sort(), ['a1', 'a3'],
    'the component search must survive a reload, not be a one-shot DOM filter');

  // Clearing the box (the native × on a search input fires "change")
  // returns to the normal paginated list.
  box.value = '';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);
  assert.equal(doc.querySelectorAll('#artifact-rows tr').length, 3, 'clearing returns to the full list');
  // The caveat is gone; with no picker active the note is simply hidden.
  assert.equal(doc.getElementById('search-note').hidden, true, 'clearing the component box hides the note again');
  assert.equal(doc.getElementById('filter-status').disabled, false, 'the filters come back with the normal list');
  assert.equal(doc.getElementById('filter-type').disabled, false);

  dom.window.close();
});

// The two-stage flow: type what you know ("openssl"), pick from the
// packages that actually exist, land on the artifacts containing
// exactly that one.
test('typing a package name shows a picker of matching packages, and choosing one narrows to its artifacts', async () => {
  const PURL = 'pkg:apk/alpine/openssl@3.1.4-r5';
  const requests = [];
  const packages = {
    total: 2,
    packages: [
      { purl: PURL, name: 'openssl', version: '3.1.4-r5', artifacts: 2 },
      { purl: 'pkg:deb/debian/openssl@3.0.11-1', name: 'openssl', version: '3.0.11-1', artifacts: 1 }
    ]
  };

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components') !== -1) {
        requests.push(url);
        if (url.indexOf('q=') !== -1) return jsonResponse(packages);
        return jsonResponse([SAMPLE_ARTIFACTS[0], SAMPLE_ARTIFACTS[2]]);
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  const box = doc.getElementById('component-input');
  box.value = 'openssl';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  // Stage 1: packages, not artifacts.
  assert.match(requests[0], /\/api\/v1\/components\?q=openssl/);
  assert.equal(doc.getElementById('component-picker').hidden, false);
  assert.equal(doc.getElementById('artifact-table').hidden, true, 'the artifact table is the wrong answer to "which packages match?"');
  assert.equal(doc.getElementById('pager').hidden, true);

  const rows = [...doc.querySelectorAll('.pkg-row')];
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /openssl/);
  assert.match(rows[0].textContent, /3\.1\.4-r5/);
  assert.match(rows[0].textContent, /2 artifacts/);
  assert.match(rows[1].textContent, /1 artifact\b/, 'singular for one');

  // Stage 2: picking one narrows to the exact purl.
  rows[0].click();
  await tick(20);

  const exact = requests[requests.length - 1];
  assert.match(exact, /purl=/);
  assert.match(exact, new RegExp(encodeURIComponent(PURL).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.equal(doc.getElementById('component-picker').hidden, true);
  assert.equal(doc.getElementById('artifact-table').hidden, false);
  assert.deepEqual([...doc.querySelectorAll('#artifact-rows tr')].map((tr) => tr.dataset.id).sort(), ['a1', 'a3']);

  // ...and back to the matches, without retyping the search.
  const back = doc.querySelector('[data-action="back-to-matches"]');
  assert.ok(back, 'a search-derived selection must offer a way back to the other matches');
  back.click();
  await tick(20);
  assert.equal(doc.querySelectorAll('.pkg-row').length, 2, 'back returns to the picker, not to the full artifact list');

  dom.window.close();
});

// A pasted purl is an exact request and must skip the picker entirely --
// otherwise someone who already knows what they want pays for a search
// they didn't need.
test('pasting a full purl goes straight to the artifacts, skipping the picker', async () => {
  const requests = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components') !== -1) {
        requests.push(url);
        return jsonResponse([SAMPLE_ARTIFACTS[0]]);
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const box = doc.getElementById('component-input');
  box.value = 'pkg:apk/alpine/openssl@3.1.4-r5';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  assert.equal(requests.length, 1);
  assert.match(requests[0], /purl=/);
  assert.doesNotMatch(requests[0], /[?&]q=/, 'a pkg: value is an exact request, not a search');
  assert.equal(doc.getElementById('component-picker').hidden, true);
  assert.equal(doc.querySelectorAll('#artifact-rows tr').length, 1);

  dom.window.close();
});

// A capped list that looks complete is worse than no list.
test('a truncated package search says how many it is not showing', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components?q=') !== -1) {
        return jsonResponse({
          total: 4312,
          packages: [{ purl: 'pkg:golang/x/y@1.0', name: 'y', version: '1.0', artifacts: 9 }]
        });
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const box = doc.getElementById('component-input');
  box.value = 'go';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  assert.match(doc.getElementById('component-picker').textContent, /of 4312 matching packages/);

  dom.window.close();
});

test('a package search that matches nothing suggests what to try, without claiming there are no artifacts', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components?q=') !== -1) return jsonResponse({ total: 0, packages: [] });
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const box = doc.getElementById('component-input');
  box.value = 'nothing-like-this';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  const picker = doc.getElementById('component-picker').textContent;
  assert.match(picker, /No package matches/);
  assert.match(picker, /nothing-like-this/);
  assert.doesNotMatch(picker, /No artifacts yet/);

  dom.window.close();
});

test('a component search that matches nothing says so, rather than "no artifacts yet"', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components') !== -1) return jsonResponse([]);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const box = doc.getElementById('component-input');
  box.value = 'pkg:apk/alpine/nothing@1.0';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  const empty = doc.querySelector('#artifact-rows .empty').textContent;
  assert.match(empty, /No artifact/);
  assert.match(empty, /pkg:apk\/alpine\/nothing@1\.0/);
  assert.doesNotMatch(empty, /No artifacts yet/, 'there ARE artifacts — none of them ship this package');

  dom.window.close();
});

test('typing a finding name shows matching ids, and choosing one lists the artifacts still affected', async () => {
  const requests = [];
  const matches = {
    total: 2,
    findings: [
      { id: 'CVE-2021-44228', title: 'log4j RCE via JNDI', severity: 'critical', artifacts: 2 },
      { id: 'CVE-2021-45046', title: 'log4j incomplete fix', severity: 'high', artifacts: 1 }
    ]
  };

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/findings?q=') !== -1) {
        requests.push(url);
        return jsonResponse(matches);
      }
      if (url.indexOf('/api/v1/findings/') !== -1) {
        requests.push(url);
        return jsonResponse([SAMPLE_ARTIFACTS[0], SAMPLE_ARTIFACTS[2]]);
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  const box = doc.getElementById('finding-input');
  box.value = 'log4j';
  box.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  assert.match(requests[0], /\/api\/v1\/findings\?q=log4j/);
  assert.equal(doc.getElementById('artifact-table').hidden, true);
  const rows = [...doc.querySelectorAll('.pkg-row')];
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /CVE-2021-44228/);
  assert.match(rows[0].textContent, /log4j RCE via JNDI/);
  assert.match(rows[0].textContent, /critical/i, 'severity is what ranks one CVE above another');
  assert.match(rows[0].textContent, /2 artifacts/);

  rows[0].click();
  await tick(20);

  assert.match(requests[requests.length - 1], /\/api\/v1\/findings\/CVE-2021-44228\/artifacts/);
  assert.equal(doc.getElementById('artifact-table').hidden, false);
  assert.deepEqual([...doc.querySelectorAll('#artifact-rows tr')].map((tr) => tr.dataset.id).sort(), ['a1', 'a3']);
  assert.match(doc.getElementById('page-range').textContent, /2 artifacts are affected/);
  assert.match(doc.getElementById('search-note').textContent, /still affected/);
  // The fleet-total card is not the match count -- same rule the
  // component search follows.
  assert.equal(doc.querySelector('#cards .n').textContent, '3');

  doc.querySelector('[data-action="back-to-matches"]').click();
  await tick(20);
  assert.equal(doc.querySelectorAll('.pkg-row').length, 2, 'back returns to the id list');

  dom.window.close();
});

test('an exact CVE id skips the picker, and starting one search clears the other', async () => {
  const requests = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.indexOf('/api/v1/components') !== -1) {
        requests.push(url);
        return jsonResponse({ total: 1, packages: [{ purl: 'pkg:apk/alpine/openssl@3.1.4-r5', name: 'openssl', version: '3.1.4-r5', artifacts: 1 }] });
      }
      if (url.indexOf('/api/v1/findings') !== -1) {
        requests.push(url);
        return jsonResponse([SAMPLE_ARTIFACTS[0]]);
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  // A component search first...
  const componentBox = doc.getElementById('component-input');
  componentBox.value = 'openssl';
  componentBox.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);
  assert.equal(doc.querySelectorAll('.pkg-row').length, 1);

  // ...then a finding one. Two active searches would mean two sources
  // of truth for one picker area.
  const findingBox = doc.getElementById('finding-input');
  findingBox.value = 'CVE-2021-44228';
  findingBox.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  const last = requests[requests.length - 1];
  assert.match(last, /\/api\/v1\/findings\/CVE-2021-44228\/artifacts/, 'an exact id goes straight to the artifacts');
  assert.doesNotMatch(last, /[?&]q=/);
  assert.equal(componentBox.value, '', 'the other search box is cleared, not left showing a query that no longer applies');
  assert.equal(doc.getElementById('component-picker').hidden, true);
  assert.equal(doc.querySelectorAll('#artifact-rows tr').length, 1);

  dom.window.close();
});

test('an artifact registered unsafe (REQUIRE_DIGEST mismatch) shows an Unsafe badge in the row and on the detail page', async () => {
  const withUnsafe = [
    { ...SAMPLE_ARTIFACTS[0], id: 'a8', ref: 'unsafe-image:1.0', unsafe: true },
    { ...SAMPLE_ARTIFACTS[1], id: 'a9', ref: 'safe-image:1.0', unsafe: false }
  ];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(withUnsafe);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  const unsafeRow = doc.querySelector('#artifact-rows tr[data-id="a8"]');
  assert.match(unsafeRow.innerHTML, /Unsafe/, 'the row for an unsafe artifact must show the Unsafe badge');

  const safeRow = doc.querySelector('#artifact-rows tr[data-id="a9"]');
  assert.doesNotMatch(safeRow.innerHTML, /Unsafe/, 'a safely-registered artifact must not show the Unsafe badge');

  doc.querySelector('button[data-action="toggle"][data-id="a8"]').click();
  assert.match(doc.getElementById('detail-body').innerHTML, /Unsafe/, 'the detail page must also show the Unsafe badge');

  dom.window.close();
});

test('a finding first seen on the artifact\'s most recent update gets a New badge', async () => {
  const withNew = [{
    id: 'a6',
    ref: 'alpine:3.19',
    type: 'image',
    status: 'scanned',
    current_stage: 'scan',
    stage_history: [],
    cve_findings: [
      // Discovered on this very update -- first_seen_at matches updated_at.
      { id: 'CVE-2024-9001', severity: 'critical', title: 'brand new', source: 'trivy', status: 'open', first_seen_at: '2026-07-19T10:00:00Z' },
      // Been open for weeks -- must not also get flagged "New".
      { id: 'CVE-2024-1', severity: 'high', title: 'old news', source: 'trivy', status: 'open', first_seen_at: '2026-06-01T00:00:00Z' }
    ],
    malware_findings: [],
    last_scan_errors: [],
    created_at: '2026-06-01T00:00:00Z',
    updated_at: '2026-07-19T10:00:00Z'
  }];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(withNew);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="a6"]').click();
  const detailHtml = doc.getElementById('detail-body').innerHTML;

  const newBadgeCount = (detailHtml.match(/>New</g) || []).length;
  assert.equal(newBadgeCount, 1, 'exactly the just-discovered finding should get a New badge');
  assert.match(detailHtml, /brand new/);
  assert.match(detailHtml, /old news/);

  dom.window.close();
});

test('sends the saved API key as a Bearer Authorization header on every request', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, headers: (opts && opts.headers) || {} });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      // Set before the inline script's IIFE runs (same timing
      // guarantee buildDom already relies on for window.fetch), so the
      // very first loadAll() call picks this up as state.apiKey.
      window.sessionStorage.setItem('scm-api-key', 'secret123');
    }
  });

  await tick(20);

  assert.ok(calls.length > 0, 'expected at least one fetch call');
  for (const c of calls) {
    assert.equal(c.headers['Authorization'], 'Bearer secret123');
  }
  assert.equal(dom.window.document.getElementById('api-key').value, 'secret123');
  dom.window.close();
});

test('shows a distinguishable message when the API key is missing or wrong (401)', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return errorResponse(401, { error: 'missing or invalid API key' });
      return errorResponse(401, { error: 'missing or invalid API key' });
    }
  });

  await tick(20);
  const status = dom.window.document.getElementById('status');
  assert.equal(status.className, 'error');
  assert.match(status.textContent, /Unauthorized/);
  dom.window.close();
});

test('saving the form keeps the API key in sessionStorage only, and re-sends it', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, headers: (opts && opts.headers) || {} });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  doc.getElementById('api-key').value = 'freshly-typed-key';
  doc.getElementById('save-api').click();
  await tick(20);

  assert.equal(dom.window.sessionStorage.getItem('scm-api-key'), 'freshly-typed-key');
  // S-10: a hand-typed key must not outlive the tab on disk.
  assert.equal(dom.window.localStorage.getItem('scm-api-key'), null, 'the key must never reach localStorage');
  const last = calls[calls.length - 1];
  assert.equal(last.headers['Authorization'], 'Bearer freshly-typed-key');
  dom.window.close();
});

test('uses window.SCM_CONFIG (injected by the render-config initContainer) when nothing is saved in sessionStorage', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, headers: (opts && opts.headers) || {} });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      // Simulates env.js, which the initContainer writes before nginx
      // ever serves this page -- see charts/supply-chain-monitor/templates/dashboard/deployment.yaml.
      // env.js no longer carries apiKey -- it was published to every
      // browser that could load the page (report S1). An explicit
      // apiBase override is still honoured, for a dashboard pointed at
      // an API that is not behind its proxy.
      window.SCM_CONFIG = { apiBase: 'http://injected-host:30300' };
    }
  });

  await tick(20);
  const doc = dom.window.document;

  assert.equal(doc.getElementById('api-base').value, 'http://injected-host:30300');
  // No key comes from env.js any more, so the field stays empty and no
  // Authorization header is sent -- the proxy adds it server-side.
  assert.equal(doc.getElementById('api-key').value, '');
  assert.ok(calls.length > 0, 'expected at least one fetch call');
  for (const c of calls) {
    assert.ok(!c.headers['Authorization'], 'browser must not send a key it does not have');
    assert.equal(c.url.indexOf('http://injected-host:30300'), 0);
  }
  dom.window.close();
});

test('a value saved in sessionStorage still overrides window.SCM_CONFIG', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, headers: (opts && opts.headers) || {} });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.sessionStorage.setItem('scm-api-key', 'manually-saved-key');
      window.SCM_CONFIG = { apiBase: 'http://injected-host:30300', apiKey: 'injected-key' };
    }
  });

  await tick(20);
  const doc = dom.window.document;

  assert.equal(doc.getElementById('api-key').value, 'manually-saved-key');
  const last = calls[calls.length - 1];
  assert.equal(last.headers['Authorization'], 'Bearer manually-saved-key');
  dom.window.close();
});

test('falls back to the old manual-entry behavior when window.SCM_CONFIG is absent (e.g. env.js failed to load)', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.getElementById('api-key').value, '');
  assert.equal(doc.getElementById('api-base').value, '/dash-api');
  dom.window.close();
});

// dashboard.allowWrites gates the controls that POST or DELETE. The
// real control is the nginx proxy's limit_except, which refuses those
// methods outright -- this only stops the page offering buttons whose
// requests would come back 403.
//
// Both directions are asserted deliberately. Only checking that the
// buttons appear when writes are allowed would pass against a page that
// always shows them, which is the bug this exists to prevent.
test('Scan and Delete are hidden unless allowWrites is exactly "true"', async () => {
  function build(config) {
    return buildDom({
      url: 'http://localhost:30301/',
      fetchImpl(url) {
        if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
        if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
        if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
        return errorResponse(404, {});
      },
      beforeParseExtra: config === undefined
        ? undefined
        : function (window) { window.SCM_CONFIG = config; }
    });
  }

  // No SCM_CONFIG at all (env.js absent, or opened as a file) -- must
  // fail closed, the same way allowManualRegistration does.
  const domNoConfig = build(undefined);
  await tick(20);
  let doc = domNoConfig.window.document;
  assert.equal(doc.querySelectorAll('#artifact-rows button[data-action="scan"]').length, 0);
  assert.equal(doc.querySelectorAll('#artifact-rows button[data-action="delete"]').length, 0);
  // Details is a read control and must survive: a read-only dashboard
  // is still a dashboard.
  assert.ok(doc.querySelectorAll('#artifact-rows button[data-action="toggle"]').length > 0);
  domNoConfig.window.close();

  // Explicitly "false" -- also hidden.
  const domFalse = build({ apiBase: '', apiKey: '', allowWrites: 'false' });
  await tick(20);
  doc = domFalse.window.document;
  assert.equal(doc.querySelectorAll('#artifact-rows button[data-action="scan"]').length, 0);
  assert.equal(doc.querySelectorAll('#artifact-rows button[data-action="delete"]').length, 0);
  domFalse.window.close();

  // Exactly "true" -- both shown, one per artifact row.
  const domTrue = build({ apiBase: '', apiKey: '', allowWrites: 'true' });
  await tick(20);
  doc = domTrue.window.document;
  const rows = doc.querySelectorAll('#artifact-rows tr[data-id]').length;
  assert.ok(rows > 0);
  assert.equal(doc.querySelectorAll('#artifact-rows button[data-action="scan"]').length, rows);
  assert.equal(doc.querySelectorAll('#artifact-rows button[data-action="delete"]').length, rows);
  domTrue.window.close();
});

// Registration is a POST, so allowManualRegistration alone is not
// enough -- the proxy would refuse it. Both gates have to be open.
test('the register link needs allowWrites as well as allowManualRegistration', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowManualRegistration: 'true', allowWrites: 'false' };
    }
  });
  await tick(20);
  assert.equal(dom.window.document.getElementById('register-link-section').hidden, true);
  dom.window.close();
});

test('the "+ Register an artifact" link stays hidden unless allowManualRegistration is exactly "true"', async () => {
  // No SCM_CONFIG at all (env.js absent) -- must fail closed, not show
  // the link by default.
  const domNoConfig = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  assert.equal(domNoConfig.window.document.getElementById('register-link-section').hidden, true);
  domNoConfig.window.close();

  // Explicitly "false" -- also hidden.
  const domFalse = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowManualRegistration: 'false' };
    }
  });
  await tick(20);
  assert.equal(domFalse.window.document.getElementById('register-link-section').hidden, true);
  domFalse.window.close();

  // Exactly "true" -- shown.
  const domTrue = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowManualRegistration: 'true', allowWrites: 'true' };
    }
  });
  await tick(20);
  assert.equal(domTrue.window.document.getElementById('register-link-section').hidden, false);
  domTrue.window.close();
});

test('the connection settings (API/Key/Refresh/status) stay visible unless showConnectionSettings is exactly "false"', async () => {
  // No SCM_CONFIG at all (env.js absent) -- opposite default from
  // allowManualRegistration: this is a display preference, not a
  // security gate, so it must stay visible, not hide by default.
  const domNoConfig = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  assert.equal(domNoConfig.window.document.getElementById('conn-settings').hidden, false);
  domNoConfig.window.close();

  // Explicitly "true" -- also visible.
  const domTrue = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', showConnectionSettings: 'true' };
    }
  });
  await tick(20);
  assert.equal(domTrue.window.document.getElementById('conn-settings').hidden, false);
  domTrue.window.close();

  // Exactly "false" -- hidden.
  const domFalse = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', showConnectionSettings: 'false' };
    }
  });
  await tick(20);
  assert.equal(domFalse.window.document.getElementById('conn-settings').hidden, true);
  domFalse.window.close();
});

test('an error stays visible even with showConnectionSettings: "false" -- a broken API must not render as a quietly-empty table', async () => {
  const domIdle = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', showConnectionSettings: 'false' };
    }
  });
  await tick(20);
  // Idle "Connected to…" text is hidden along with the rest of the
  // connection settings when there's nothing wrong to report.
  assert.equal(domIdle.window.document.getElementById('status').hidden, true);
  domIdle.window.close();

  const domError = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl() {
      return Promise.reject(new Error('network down'));
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', showConnectionSettings: 'false' };
    }
  });
  await tick(20);
  const status = domError.window.document.getElementById('status');
  assert.equal(status.hidden, false, 'an error must override the hidden setting');
  assert.match(status.textContent, /Couldn't reach/);
  domError.window.close();
});

test('clicking "+ Register an artifact" opens the register modal, closing on outside click/Escape/close button and after a successful submit', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url) && opts && opts.method === 'POST') {
        return jsonResponse({ id: 'new1', ...JSON.parse(opts.body) });
      }
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowManualRegistration: 'true', allowWrites: 'true' };
    }
  });

  await tick(20);
  const doc = dom.window.document;
  const overlay = doc.getElementById('register-modal-overlay');
  assert.equal(overlay.hidden, true, 'starts hidden');

  doc.getElementById('register-link').click();
  assert.equal(overlay.hidden, false, 'opens on link click');

  // Inside click doesn't close it.
  doc.querySelector('#register-modal-overlay .modal-box').click();
  assert.equal(overlay.hidden, false);

  // Outside click does.
  overlay.click();
  assert.equal(overlay.hidden, true);

  // Escape closes it too.
  doc.getElementById('register-link').click();
  assert.equal(overlay.hidden, false);
  doc.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(overlay.hidden, true);

  // Close button.
  doc.getElementById('register-link').click();
  assert.equal(overlay.hidden, false);
  doc.getElementById('register-modal-close').click();
  assert.equal(overlay.hidden, true);

  // A successful submit closes the modal too.
  doc.getElementById('register-link').click();
  doc.getElementById('reg-ref').value = 'alpine:3.19';
  doc.getElementById('register-form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
  await tick(20);
  assert.equal(overlay.hidden, true, 'a successful registration closes the modal');

  dom.window.close();
});

test('register form POSTs the entered ref/type and reloads the list', async () => {
  const calls = [];
  let registered = false;

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, method: (opts && opts.method) || 'GET', body: opts && opts.body });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url) && opts && opts.method === 'POST') {
        registered = true;
        return jsonResponse({ id: 'new1', ...JSON.parse(opts.body) });
      }
      if (isArtifactsList(url)) {
        return artifactsPage(registered ? SAMPLE_ARTIFACTS.slice(0, 1) : []);
      }
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  doc.getElementById('reg-ref').value = 'ghcr.io/example/app:1.0';
  doc.getElementById('reg-type').value = 'image';
  doc.getElementById('register-form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));

  await tick(20);

  const postCall = calls.find((c) => c.method === 'POST');
  assert.ok(postCall, 'expected a POST to /api/v1/artifacts');
  const body = JSON.parse(postCall.body);
  assert.equal(body.ref, 'ghcr.io/example/app:1.0');
  assert.equal(body.type, 'image');

  const rows = doc.querySelectorAll('#artifact-rows tr[data-id]');
  assert.equal(rows.length, 1, 'list should have reloaded after registering');

  dom.window.close();
});

test('registering with maintainer team + email sends both fields and clears them on success', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, method: (opts && opts.method) || 'GET', body: opts && opts.body });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url) && opts && opts.method === 'POST') {
        return jsonResponse({ id: 'new1', ...JSON.parse(opts.body) });
      }
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  doc.getElementById('reg-ref').value = 'ghcr.io/example/app:1.0';
  doc.getElementById('reg-maintainer-team').value = 'platform-security';
  doc.getElementById('reg-maintainer-email').value = 'platform-security@example.com';
  doc.getElementById('register-form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
  await tick(20);

  const postCall = calls.find((c) => c.method === 'POST');
  assert.ok(postCall, 'expected a POST to /api/v1/artifacts');
  const body = JSON.parse(postCall.body);
  assert.equal(body.maintainer_team, 'platform-security');
  assert.equal(body.maintainer_email, 'platform-security@example.com');

  assert.equal(doc.getElementById('reg-maintainer-team').value, '', 'maintainer team cleared after success');
  assert.equal(doc.getElementById('reg-maintainer-email').value, '', 'maintainer email cleared after success');

  dom.window.close();
});

test('registering with only maintainer team (no email) is rejected client-side without a request', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, method: (opts && opts.method) || 'GET' });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  doc.getElementById('reg-ref').value = 'ghcr.io/example/app:1.0';
  doc.getElementById('reg-maintainer-team').value = 'platform-security';
  doc.getElementById('register-form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
  await tick(20);

  assert.ok(!calls.some((c) => c.method === 'POST'), 'must not POST with only one maintainer field filled in');
  assert.match(doc.getElementById('status').textContent, /must both be filled in/);

  dom.window.close();
});

test('filling in the expected-digest field sends expected_digest and surfaces a mismatch error without clearing the form', async () => {
  const calls = [];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, method: (opts && opts.method) || 'GET', body: opts && opts.body });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url) && opts && opts.method === 'POST') {
        return errorResponse(409, { error: 'resolved digest does not match the expected digest -- registration refused' });
      }
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.getElementById('reg-ref').value = 'alpine:3.19';
  doc.getElementById('reg-expected-digest').value = 'sha256:expected';
  doc.getElementById('register-form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
  await tick(20);

  const postCall = calls.find((c) => c.method === 'POST');
  assert.ok(postCall, 'expected a POST to /api/v1/artifacts');
  const body = JSON.parse(postCall.body);
  assert.equal(body.expected_digest, 'sha256:expected');

  assert.match(doc.getElementById('status').textContent, /does not match the expected digest/);
  // The mismatch was rejected server-side -- the typed ref/digest stay
  // put so the user doesn't have to retype them to try again.
  assert.equal(doc.getElementById('reg-ref').value, 'alpine:3.19');

  dom.window.close();
});

test('leaving the expected-digest field blank registers normally, with no expected_digest sent', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, method: (opts && opts.method) || 'GET', body: opts && opts.body });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url) && opts && opts.method === 'POST') {
        return jsonResponse({ id: 'new1', ...JSON.parse(opts.body) });
      }
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;
  doc.getElementById('reg-ref').value = 'alpine:3.19';
  doc.getElementById('register-form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
  await tick(20);

  const postCall = calls.find((c) => c.method === 'POST');
  assert.ok(postCall, 'expected a POST to /api/v1/artifacts');
  const body = JSON.parse(postCall.body);
  assert.equal('expected_digest' in body, false, 'no expected_digest key when the field is left blank');

  dom.window.close();
});

test('clicking Delete and confirming sends a DELETE request and reloads the list', async () => {
  const calls = [];
  let deleted = false;

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      const method = (opts && opts.method) || 'GET';
      calls.push({ url, method });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (method === 'DELETE' && /\/api\/v1\/artifacts\/a1$/.test(url)) {
        deleted = true;
        return jsonResponse({});
      }
      if (isArtifactsList(url)) {
        return artifactsPage(deleted ? SAMPLE_ARTIFACTS.slice(1) : SAMPLE_ARTIFACTS);
      }
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      // Delete is a write control, so it only renders where the
      // deployment allows writes -- see dashboard.allowWrites.
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowWrites: 'true' };
      // confirm() is a real, blocking browser dialog -- stub it to
      // drive the "user clicked OK" path deterministically.
      window.confirm = () => true;
    }
  });

  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.querySelectorAll('#artifact-rows tr[data-id]').length, 3);

  doc.querySelector('button[data-action="delete"][data-id="a1"]').click();
  await tick(20);

  const deleteCall = calls.find((c) => c.method === 'DELETE');
  assert.ok(deleteCall, 'expected a DELETE request');
  assert.match(deleteCall.url, /\/api\/v1\/artifacts\/a1$/);

  const rows = doc.querySelectorAll('#artifact-rows tr[data-id]');
  assert.equal(rows.length, 2, 'list should have reloaded without the deleted artifact');

  dom.window.close();
});

test('clicking Delete from the detail page removes the artifact and navigates back to the list', async () => {
  const calls = [];
  let deleted = false;

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      const method = (opts && opts.method) || 'GET';
      calls.push({ url, method });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (method === 'DELETE' && /\/api\/v1\/artifacts\/a1$/.test(url)) {
        deleted = true;
        return jsonResponse({});
      }
      if (isArtifactsList(url)) {
        return artifactsPage(deleted ? SAMPLE_ARTIFACTS.slice(1) : SAMPLE_ARTIFACTS);
      }
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.confirm = () => true;
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  assert.equal(doc.getElementById('detail-view').hidden, false);

  doc.querySelector('#detail-body button[data-action="delete"][data-id="a1"]').click();
  await tick(20);

  const deleteCall = calls.find((c) => c.method === 'DELETE');
  assert.ok(deleteCall, 'expected a DELETE request');

  assert.equal(dom.window.location.hash, '', 'deleting the artifact you are viewing returns to the list');
  assert.equal(doc.getElementById('detail-view').hidden, true, 'the detail page closes');
  assert.equal(doc.getElementById('list-view').hidden, false, 'the list is shown again');

  dom.window.close();
});

test('clicking Delete and cancelling the confirm dialog makes no request', async () => {
  const calls = [];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      const method = (opts && opts.method) || 'GET';
      calls.push({ url, method });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      // Delete is a write control, so it only renders where the
      // deployment allows writes -- see dashboard.allowWrites.
      window.SCM_CONFIG = { apiBase: '', apiKey: '', allowWrites: 'true' };
      window.confirm = () => false;
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="delete"][data-id="a1"]').click();
  await tick(20);

  assert.ok(!calls.some((c) => c.method === 'DELETE'), 'no DELETE call should be made when the user cancels');
  assert.equal(doc.querySelectorAll('#artifact-rows tr[data-id]').length, 3, 'list unchanged');

  dom.window.close();
});

// The list endpoint is paginated server-side, so the dashboard sends
// limit/offset and drives Previous/Next off the total the server
// reports -- these two tests pin the request it actually makes, which
// is the part a stale offset or a dropped filter breaks silently.
test('Next and Previous request the neighbouring page and show the current range', async () => {
  const requested = [];
  const page = (offset) => SAMPLE_ARTIFACTS.slice(0, 1).map((a) => ({ ...a, id: 'p' + offset }));
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) {
        requested.push(url);
        const offset = Number(new URL(url, 'http://x').searchParams.get('offset'));
        // 120 artifacts total: page 1 has a next, and offset 50 has both.
        return jsonResponse({ total: 120, artifacts: page(offset) });
      }
      return errorResponse(404, { error: 'not found' });
    }
  });

  await tick(20);
  const doc = dom.window.document;

  assert.match(requested[0], /limit=50&offset=0/);
  assert.match(doc.getElementById('page-range').textContent, /1–50 of 120/);
  assert.equal(doc.getElementById('page-prev').disabled, true, 'no previous page from offset 0');
  assert.equal(doc.getElementById('page-next').disabled, false);

  doc.getElementById('page-next').click();
  await tick(20);
  assert.match(requested[requested.length - 1], /limit=50&offset=50/);
  assert.match(doc.getElementById('page-range').textContent, /51–100 of 120/);
  assert.equal(doc.getElementById('page-prev').disabled, false);

  doc.getElementById('page-prev').click();
  await tick(20);
  assert.match(requested[requested.length - 1], /limit=50&offset=0/);

  dom.window.close();
});

test('choosing a status filter sends it to the server and returns to the first page', async () => {
  const requested = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) {
        requested.push(url);
        return jsonResponse({ total: 120, artifacts: SAMPLE_ARTIFACTS.slice(0, 1) });
      }
      return errorResponse(404, { error: 'not found' });
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.getElementById('page-next').click();
  await tick(20);
  assert.match(requested[requested.length - 1], /offset=50/);

  const status = doc.getElementById('filter-status');
  status.value = 'scanned';
  status.dispatchEvent(new dom.window.Event('change'));
  await tick(20);

  const last = requested[requested.length - 1];
  assert.match(last, /status=scanned/, 'the filter is applied by the server, not client-side');
  assert.match(last, /offset=0/, 'changing a filter goes back to the first page');

  // The cards stay fleet-wide while a filter narrows the table: this
  // reads SAMPLE_STATS' 3, not the filtered list's 120 or the one row
  // on screen. Same rule the component-search test asserts a few tests
  // up -- the cards answer "how much is there", which a filter doesn't
  // change, and the filtered count has the pager line to itself.
  assert.equal(doc.querySelector('#cards .n').textContent, '3',
    'the Artifacts card is the fleet total, not the filtered page count');

  dom.window.close();
});

// The "SBOM changes" section on the detail page. It loads on its own,
// after the page is already rendered, so these wait for it to fill in.
const SAMPLE_DIFF = {
  from: '2026-08-14T10:00:00Z',
  to: '2026-08-15T10:00:00Z',
  added: [{ purl: 'pkg:apk/alpine/curl@8.5.0-r0', name: 'curl', version: '8.5.0-r0' }],
  removed: [{ purl: 'pkg:apk/alpine/apk-tools@2.14.4-r0', name: 'apk-tools', version: '2.14.4-r0' }],
  version_changed: [{ purl: 'pkg:apk/alpine/openssl@3.1.4-r6', from: '3.1.4-r5', to: '3.1.4-r6' }]
};

function diffDom(diffBody) {
  return buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.includes('/components/diff')) return jsonResponse(diffBody);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });
}

test('the detail page shows SBOM changes, with upgrades separate from adds and removes', async () => {
  const dom = diffDom(SAMPLE_DIFF);
  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);

  const section = doc.getElementById('sbom-changes');
  assert.ok(section, 'no #sbom-changes section on the detail page');
  const text = section.textContent;

  // An upgrade is ONE entry under its own heading -- not an add plus a
  // remove, which is what a purl-keyed diff would show (a purl embeds
  // its version).
  assert.match(text, /Upgraded/);
  assert.match(text, /3\.1\.4-r5 → 3\.1\.4-r6/);
  assert.match(text, /Added/);
  assert.match(text, /curl/);
  assert.match(text, /Removed/);
  assert.match(text, /apk-tools/);

  dom.window.close();
});

// Two different empty states, and conflating them would mislead: an
// SBOM that genuinely didn't change vs. one that has never had two
// snapshots to compare.
test('SBOM changes distinguishes "no changes" from "not enough history"', async () => {
  const unchanged = diffDom({ from: '2026-08-14T10:00:00Z', to: '2026-08-15T10:00:00Z', added: [], removed: [], version_changed: [] });
  await tick(20);
  unchanged.window.document.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);
  assert.match(unchanged.window.document.getElementById('sbom-changes').textContent, /No component changes/);
  unchanged.window.close();

  const noHistory = diffDom({ from: null, to: null, added: [], removed: [], version_changed: [] });
  await tick(20);
  noHistory.window.document.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);
  assert.match(noHistory.window.document.getElementById('sbom-changes').textContent, /Not enough SBOM history/);
  noHistory.window.close();
});

// A failure here must stay inside the section: the rest of the detail
// page loaded fine and should not be replaced by an error.
test('a failing SBOM-changes request does not break the rest of the detail page', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.includes('/components/diff')) return errorResponse(500, { error: 'boom' });
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });
  await tick(20);
  const doc = dom.window.document;
  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);

  assert.match(doc.getElementById('sbom-changes').textContent, /Could not load SBOM changes/);
  // The rest of the page is still there.
  assert.match(doc.getElementById('detail-body').textContent, /alpine:3\.19/);
  assert.equal(doc.getElementById('status').className, '', 'a section-level failure must not flag the whole page');

  dom.window.close();
});

// Licenses in the component picker. Shown only when the SBOM carried
// any -- a column of blanks on every row would be noise, since most
// packages in a real inventory have none recorded.
test('the component picker shows licenses when a package has them', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.includes('/api/v1/components?q=')) {
        return jsonResponse({
          total: 2,
          packages: [
            { purl: 'pkg:npm/bad@1.0.0', name: 'bad', version: '1.0.0', licenses: 'AGPL-3.0-only', artifacts: 3 },
            { purl: 'pkg:npm/plain@1.0.0', name: 'plain', version: '1.0.0', artifacts: 1 }
          ]
        });
      }
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });
  await tick(20);
  const doc = dom.window.document;

  const input = doc.getElementById('component-input');
  input.value = 'a';
  input.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);

  const rows = [...doc.querySelectorAll('#component-picker .pkg-row')];
  assert.equal(rows.length, 2, 'expected both packages in the picker');
  assert.match(rows[0].textContent, /AGPL-3\.0-only/);
  // The package with no licenses gets no license cell at all.
  assert.equal(rows[1].querySelectorAll('.pkg-license').length, 0);

  dom.window.close();
});

// A 404 from the diff endpoint is ambiguous and the two meanings have
// opposite fixes, so the section has to tell them apart rather than
// showing one red error for both.
function sbomChangesText(fetchDiffImpl) {
  return buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.includes('/components/diff')) return fetchDiffImpl();
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });
}

// The failure seen in a real deployment: the dashboard ships as a
// ConfigMap straight from git while the API ships as an image tag, so a
// merge can put this section in front of a binary that predates the
// endpoint. Go's ServeMux answers an unknown route with PLAIN TEXT, so
// there is no JSON error body -- that absence is what identifies it.
test('SBOM changes reports a version skew when the API has no such route', async () => {
  const dom = sbomChangesText(() => Promise.resolve({
    ok: false,
    status: 404,
    statusText: 'Not Found',
    // No JSON body -- exactly what Go's ServeMux returns.
    json: () => Promise.reject(new Error('not json'))
  }));
  await tick(20);
  const doc = dom.window.document;
  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);

  const text = doc.getElementById('sbom-changes').textContent;
  assert.match(text, /needs a newer monitor-api/);
  // Not presented as a failure of the artifact or the page.
  assert.doesNotMatch(text, /Could not load/);
  assert.equal(doc.getElementById('status').className, '');

  dom.window.close();
});

// The other 404: the endpoint exists and says the artifact does not.
test('SBOM changes reports a deleted artifact distinctly from a version skew', async () => {
  const dom = sbomChangesText(() => errorResponse(404, { error: 'artifact "a1" not found' }));
  await tick(20);
  const doc = dom.window.document;
  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);

  const text = doc.getElementById('sbom-changes').textContent;
  assert.match(text, /no longer exists/);
  assert.doesNotMatch(text, /newer monitor-api/);

  dom.window.close();
});

// Anything else still surfaces its message -- a 500 is a real problem
// and must not be dressed up as a missing feature.
test('SBOM changes still reports non-404 failures as errors', async () => {
  const dom = sbomChangesText(() => errorResponse(500, { error: 'boom' }));
  await tick(20);
  const doc = dom.window.document;
  doc.querySelector('button[data-action="toggle"][data-id="a1"]').click();
  await tick(20);

  const text = doc.getElementById('sbom-changes').textContent;
  assert.match(text, /Could not load SBOM changes/);
  assert.match(text, /boom/);

  dom.window.close();
});

// Scan freshness. The per-row badge is computed in the dashboard while
// the "Not scanned recently" card comes from the server's own count, so
// the two must apply the SAME rule or they contradict each other.
const NOW = Date.now();
const daysAgo = (n) => new Date(NOW - n * 24 * 60 * 60 * 1000).toISOString();

function freshnessDom(staleAfterDays, staleCount, artifacts) {
  return buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) {
        return jsonResponse(Object.assign({}, SAMPLE_STATS, {
          total: artifacts.length,
          stale_after_days: staleAfterDays,
          stale: staleCount
        }));
      }
      if (url.includes('/components/diff')) return jsonResponse({ from: null, to: null, added: [], removed: [], version_changed: [] });
      if (isArtifactsList(url)) return artifactsPage(artifacts);
      return errorResponse(404, { error: 'not found' });
    }
  });
}

const staleArtifact = Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'old', ref: 'stale:1', last_scan_at: daysAgo(30) });
const freshArtifact = Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'new', ref: 'fresh:1', last_scan_at: daysAgo(1) });
// Never scanned: last_scan_at absent entirely.
const neverScanned = Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'never', ref: 'never:1', status: 'registered' });
delete neverScanned.last_scan_at;

test('a stale artifact is badged, a fresh one is not', async () => {
  const dom = freshnessDom(7, 1, [staleArtifact, freshArtifact]);
  await tick(20);
  const doc = dom.window.document;

  const stale = doc.querySelector('#artifact-rows tr[data-id="old"]');
  const fresh = doc.querySelector('#artifact-rows tr[data-id="new"]');
  assert.match(stale.textContent, /STALE/);
  assert.doesNotMatch(fresh.textContent, /STALE/);

  // And the card, appended last so existing positional assertions hold.
  const cards = [...doc.querySelectorAll('#cards .n')].map((n) => n.textContent);
  assert.equal(cards[cards.length - 1], '1');
  assert.match(doc.getElementById('cards').textContent, /Not scanned recently/);

  dom.window.close();
});

// The rule that keeps the badge and the server's count in agreement. In
// JS a missing date compares as older than any cutoff, so without the
// explicit guard a never-scanned artifact badges as stale while the SQL
// count excludes it — the card and the rows would contradict.
test('a never-scanned artifact is not badged stale', async () => {
  const dom = freshnessDom(7, 0, [neverScanned]);
  await tick(20);
  const doc = dom.window.document;

  const row = doc.querySelector('#artifact-rows tr[data-id="never"]');
  assert.doesNotMatch(row.textContent, /STALE/,
    'never-scanned is a different state — already swept as "registered", and excluded from the server count');

  dom.window.close();
});

// 0 means the warning is switched off, not that everything is stale.
test('freshness disabled shows no badge and no card', async () => {
  const dom = freshnessDom(0, 0, [staleArtifact]);
  await tick(20);
  const doc = dom.window.document;

  assert.doesNotMatch(doc.querySelector('#artifact-rows tr[data-id="old"]').textContent, /STALE/);
  assert.doesNotMatch(doc.getElementById('cards').textContent, /Not scanned recently/);

  dom.window.close();
});

// The 10s refresh used to close the maintainer editor out from under
// you. render() rebuilds the detail page and the editor is emitted
// hidden every pass, its open state living only in the DOM -- so a poll
// mid-edit reverted it and threw away what had been typed.
//
// Driven by capturing the real interval callback rather than waiting on
// a timer, so this asserts against the actual poll the page installs.
test('the refresh poll does not close the maintainer editor mid-edit', async () => {
  let poll;
  const artifact = Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'a1', maintainer_team: '', maintainer_email: '' });
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (url.includes('/components/diff')) return jsonResponse({ from: null, to: null, added: [], removed: [], version_changed: [] });
      if (isArtifactsList(url)) return artifactsPage([artifact]);
      return errorResponse(404, { error: 'not found' });
    },
    beforeParseExtra(window) {
      window.setInterval = (fn, ms) => { if (ms === 10000) poll = fn; return 0; };
    }
  });
  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('[data-action="edit-maintainer"]').click();
  const box = doc.getElementById('maintainer-edit');
  assert.equal(box.hidden, false, 'precondition: Edit opens the editor');
  doc.getElementById('maintainer-edit-team').value = 'platform';

  assert.ok(poll, 'the page must install a 10s refresh for this test to mean anything');
  poll();
  await tick(20);

  const after = doc.getElementById('maintainer-edit');
  assert.equal(after.hidden, false, 'the poll closed the editor — this is the bug');
  assert.equal(doc.getElementById('maintainer-edit-team').value, 'platform',
    'the poll discarded what had been typed');

  // And it must resume once the edit is over, or the page freezes.
  doc.querySelector('[data-action="cancel-edit-maintainer"]').click();
  let refetched = false;
  const realFetch = dom.window.fetch;
  dom.window.fetch = (u) => { refetched = true; return realFetch(u); };
  poll();
  await tick(20);
  assert.ok(refetched, 'polling must resume after Cancel');

  dom.window.close();
});

// The dashboard must call the SAME-ORIGIN proxy wherever it is served
// from, and must never carry a key in the request.
//
// This replaces an origin-derived rule that was correct while the
// browser held a key and called monitor-api directly. It no longer
// does: the key was published in env.js to anyone who could load the
// page (report S1), so the dashboard now calls /dash-api on its own
// origin and its nginx attaches Authorization server-side.
test('the dashboard calls the same-origin proxy and sends no key', async () => {
  const seen = [];
  const headers = [];
  const domFor = (url) => buildDom({
    url,
    fetchImpl(u, opts) {
      seen.push(u);
      headers.push((opts && opts.headers) || {});
      if (u.includes('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (u.includes('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (u.includes('/components/diff')) return jsonResponse({ from: null, to: null, added: [], removed: [], version_changed: [] });
      if (isArtifactsList(u)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });

  // Both the Gateway path and the dashboard's own NodePort must behave
  // identically -- the proxy exists on both.
  for (const origin of ['https://localhost:30443/', 'http://localhost:30301/']) {
    seen.length = 0;
    headers.length = 0;
    const dom = domFor(origin);
    await tick(20);

    const calls = seen.filter((u) => u.includes('/api/v1/'));
    assert.ok(calls.length > 0, `no API calls made from ${origin}`);
    for (const u of calls) {
      assert.ok(u.startsWith('/dash-api/'),
        `called ${u} from ${origin} -- must go through the same-origin proxy, which is what holds the key`);
    }
    for (const h of headers) {
      assert.ok(!h.Authorization,
        'the browser sent an Authorization header -- it should hold no key at all');
    }
    dom.window.close();
  }
});

// Failed scans, fleet-wide. The per-row badge only ever showed failures
// on the page in front of you, so a few scattered through a large store
// were invisible without going looking for them.
test('failed scans get a card, and only when there are any', async () => {
  const withFailures = (n) => buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) {
        return jsonResponse(Object.assign({}, SAMPLE_STATS, {
          by_status: n ? { scanned: 2, failed: n } : { scanned: 2 }
        }));
      }
      if (url.includes('/components/diff')) return jsonResponse({ from: null, to: null, added: [], removed: [], version_changed: [] });
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, { error: 'not found' });
    }
  });

  const failing = withFailures(3);
  await tick(20);
  const cards = failing.window.document.getElementById('cards');
  assert.match(cards.textContent, /Failed scans/);
  const card = cards.querySelector('.card-danger');
  assert.ok(card, 'the failure card must be visually distinct — an alarm styled like every other card is not a flag');
  assert.equal(card.querySelector('.n').textContent, '3');
  failing.window.close();

  // Zero failures: no card at all. A permanent "0 failed" is wallpaper,
  // and wallpaper is what you stop seeing before the one that matters.
  const clean = withFailures(0);
  await tick(20);
  assert.doesNotMatch(clean.window.document.getElementById('cards').textContent, /Failed scans/);
  clean.window.close();
});

// The detail page carries it too, next to the status badge.
test('the detail page badges a stale artifact', async () => {
  const dom = freshnessDom(7, 1, [staleArtifact]);
  await tick(20);
  const doc = dom.window.document;
  doc.querySelector('button[data-action="toggle"][data-id="old"]').click();
  await tick(20);

  assert.match(doc.getElementById('detail-body').textContent, /STALE/);
  dom.window.close();
});

// The policy badge has THREE states, and the third is the point.
//
// The chart ships an empty policy by default, so if "no policy
// configured" rendered as a pass, every default deployment would show a
// green "Policy OK" badge having checked nothing -- an all-clear nobody
// earned, on the screen people use to decide whether something is safe
// to ship.
test('the detail page shows policy pass, violations, and "no policy" as three distinct states', async () => {
  async function badgeFor(policyBody) {
    const dom = buildDom({
      url: 'http://localhost:30301/#/artifacts/a1',
      fetchImpl(url) {
        if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
        if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
        if (/\/policy$/.test(url)) return jsonResponse(policyBody);
        if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
        return errorResponse(404, {});
      }
    });
    await tick(20);
    // Closed before returning, like every other test here: each window
    // starts the dashboard's own 10s poll interval, and a leaked one
    // keeps Node's event loop alive so the whole FILE times out even
    // though every assertion passed.
    var html = dom.window.document.getElementById('policy-badge').innerHTML;
    dom.window.close();
    return html;
  }

  const pass = await badgeFor({ pass: true, configured: true, violations: [] });
  assert.match(pass, /Policy OK/, 'a configured policy that passes shows a pass badge');
  assert.doesNotMatch(pass, /badge-danger/, 'a pass is not rendered as a failure');

  const failed = await badgeFor({
    pass: false,
    configured: true,
    violations: [
      { rule: 'maxSeverity', detail: 'cve: critical finding "openssl bug" exceeds the "high" this policy allows', finding_id: 'CVE-2024-1234' },
      { rule: 'requireSBOM', detail: 'no SBOM document has been generated for this artifact' }
    ]
  });
  assert.match(failed, /badge-danger/, 'a violation is rendered as a failure');
  assert.match(failed, /2 violations/, 'the badge counts the violations');
  assert.match(failed, /requireSBOM/, 'the reasons are available without leaving the page');

  const none = await badgeFor({ pass: true, configured: false, violations: [] });
  assert.match(none, /No policy/, 'an unconfigured policy says so');
  assert.doesNotMatch(none, /badge-success/, 'an unconfigured policy must NOT render as a green pass -- nothing was checked');
  assert.doesNotMatch(none, /Policy OK/, 'an unconfigured policy must not claim the artifact passed');
});

// A failed policy request must leave the badge empty rather than
// rendering an error where a verdict belongs -- "I could not find out"
// is easily misread as "fine".
test('a failing policy request leaves the badge empty rather than showing a verdict', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (/\/policy$/.test(url)) return errorResponse(500, { error: 'boom' });
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  assert.equal(doc.getElementById('policy-badge').innerHTML, '', 'no badge at all when the verdict could not be fetched');
  assert.match(doc.getElementById('detail-body').innerHTML, /Last scan/, 'the rest of the detail page still renders');
  dom.window.close();
});

// KEV/EPSS ordering is the point of the enrichment, and it is NOT the
// same as sorting by severity.
//
// KEV is an observation (exploitation seen in the wild), EPSS is a
// prediction, severity describes impact if it happens. So a MEDIUM with
// a live exploit belongs above a CRITICAL nobody has ever touched --
// which is exactly the case this asserts, because sorting by severity
// would get it backwards.
test('findings are ordered known-exploited first, then EPSS, then severity', async () => {
  const artifact = {
    ...SAMPLE_ARTIFACTS[0],
    id: 'a1',
    cve_findings: [
      { id: 'CVE-CRIT-QUIET', severity: 'critical', epss_score: 0.0001, known_exploited: false },
      { id: 'CVE-MED-EXPLOITED', severity: 'medium', epss_score: 0.5, known_exploited: true },
      { id: 'CVE-HIGH-LIKELY', severity: 'high', epss_score: 0.8, known_exploited: false },
      { id: 'CVE-LOW-QUIET', severity: 'low', epss_score: 0, known_exploited: false }
    ]
  };

  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([artifact]);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const body = dom.window.document.getElementById('detail-body').innerHTML;

  const order = ['CVE-MED-EXPLOITED', 'CVE-HIGH-LIKELY', 'CVE-CRIT-QUIET', 'CVE-LOW-QUIET']
    .map((id) => body.indexOf(id));
  assert.ok(order.every((i) => i >= 0), 'every finding is rendered');
  for (let i = 1; i < order.length; i++) {
    assert.ok(
      order[i - 1] < order[i],
      `expected ordering known-exploited > EPSS > severity; got positions ${JSON.stringify(order)}`
    );
  }

  assert.match(body, /Known exploited/, 'the KEV finding carries a badge');
  assert.match(body, /EPSS 80%/, 'a high EPSS score is shown as a percentage');
  // Most CVEs score near zero; a list where every row says "EPSS 0.0%"
  // is a list where the number means nothing.
  assert.doesNotMatch(body, /EPSS 0\.0%/, 'near-zero EPSS scores are not badged');

  dom.window.close();
});

// Enrichment is optional and older artifacts predate it, so findings
// with neither field must render exactly as before.
test('findings with no enrichment render without KEV or EPSS badges', async () => {
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(SAMPLE_ARTIFACTS);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const body = dom.window.document.getElementById('detail-body').innerHTML;
  assert.doesNotMatch(body, /Known exploited/);
  assert.doesNotMatch(body, /EPSS/);
  assert.match(body, /openssl bug/, 'the findings themselves still render');
  dom.window.close();
});

// Provenance has FOUR states and the fourth is the point: a verified
// image produces no finding, so "signed", "cosign is off" and "not
// scanned since it was enabled" would otherwise all render as nothing,
// and a blank read as "fine" is an all-clear nobody earned.
test('the provenance badge distinguishes signed, unsigned, unverified and not-checked', async () => {
  const artifacts = [
    { ...SAMPLE_ARTIFACTS[0], id: 'p1', ref: 'reg/signed:1', provenance: 'verified', provenance_trust_root: 'private Sigstore, trusted root /etc/sigstore/trusted_root.json' },
    { ...SAMPLE_ARTIFACTS[0], id: 'p2', ref: 'reg/unsigned:1', provenance: 'unsigned', provenance_trust_root: 'public Sigstore' },
    { ...SAMPLE_ARTIFACTS[0], id: 'p3', ref: 'reg/unknownstate:1', provenance: 'unverified', provenance_trust_root: 'public Sigstore' },
    { ...SAMPLE_ARTIFACTS[0], id: 'p4', ref: 'reg/notchecked:1' }
  ];

  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(artifacts);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const rowHtml = (id) => doc.querySelector(`#artifact-rows tr[data-id="${id}"]`).innerHTML;

  assert.match(rowHtml('p1'), /badge-success[^>]*>Signed</, 'a verified image is badged, even though it has no finding');
  assert.match(rowHtml('p1'), /private Sigstore/, 'the badge names WHICH Sigstore verified it');

  assert.match(rowHtml('p2'), /badge-danger[^>]*>Unsigned</);

  // "Could not find out" must not look like "unsigned" -- that is an
  // accusation the data does not support.
  assert.match(rowHtml('p3'), /badge-warning[^>]*>Unverified</);
  assert.doesNotMatch(rowHtml('p3'), />Unsigned</, 'a failed check was rendered as unsigned');

  // Not checked renders nothing: a "we did not check" badge on every
  // row of every deployment that never enables cosign is noise forever.
  assert.doesNotMatch(rowHtml('p4'), />Signed<|>Unsigned<|>Unverified</);

  dom.window.close();
});

// Scan errors used to render as a bare line of red text at the very
// foot of the detail page, with no heading saying what it was. They now
// get a titled section of their own.
test('scan errors render as a titled section, not an unlabelled line', async () => {
  const artifact = {
    ...SAMPLE_ARTIFACTS[0],
    id: 'a1',
    status: 'failed',
    last_scan_errors: ['Image not found in the registry'],
    last_scan_error_at: '2026-08-22T10:00:00Z',
    last_scan_at: '2026-08-22T10:00:00Z'
  };
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([artifact]);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const body = doc.getElementById('detail-body').innerHTML;
  assert.match(body, /<h3[^>]*>Scan errors<\/h3>/, 'the errors need a heading naming them');
  assert.ok(doc.getElementById('scan-errors'), 'the errors live in a panel of their own');
  assert.match(body, /Image not found in the registry/, 'the message itself still renders');
  assert.match(body, /Failing/, 'an unrecovered artifact is flagged as currently failing');
  dom.window.close();
});

// The record is deliberately retained after a later successful scan, so
// the section must say so. Showing a stale failure with no indication
// that it is stale would report a healthy artifact as broken -- the
// exact opposite of the bug this feature fixes.
test('a scan error kept after a successful rescan reads as history, not an active alarm', async () => {
  const artifact = {
    ...SAMPLE_ARTIFACTS[0],
    id: 'a1',
    status: 'scanned',
    last_scan_errors: ['Image not found in the registry'],
    last_scan_error_at: '2026-08-20T10:00:00Z',
    last_scan_at: '2026-08-22T10:00:00Z'
  };
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([artifact]);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const body = doc.getElementById('detail-body').innerHTML;
  assert.match(body, /<h3[^>]*>Last scan errors<\/h3>/, 'the heading marks it as a past failure');
  assert.match(body, /Resolved/, 'a recovered artifact must not read as currently failing');
  assert.doesNotMatch(body, /Failing/, 'the active-failure wording must not survive recovery');
  assert.match(doc.getElementById('scan-errors').className, /errs-resolved/, 'the panel drops its alarm styling');
  dom.window.close();
});

// Missing last_scan_error_at (an older API, or a row written before the
// column existed) must not be read as "resolved" -- undated is treated
// as current, because claiming a failure is fixed on absent data is the
// one answer that actively misleads.
test('an undated scan error is treated as current rather than resolved', async () => {
  const artifact = {
    ...SAMPLE_ARTIFACTS[0],
    id: 'a1',
    status: 'scanned',
    last_scan_errors: ['clamav: connection refused'],
    last_scan_at: '2026-08-22T10:00:00Z'
  };
  const dom = buildDom({
    url: 'http://localhost:30301/#/artifacts/a1',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([artifact]);
      return errorResponse(404, {});
    }
  });
  await tick(20);
  const doc = dom.window.document;
  const body = doc.getElementById('detail-body').innerHTML;
  assert.match(body, /<h3[^>]*>Scan errors<\/h3>/, 'undated errors keep the current-failure heading');
  assert.doesNotMatch(body, /Resolved/, 'absent data must never be reported as recovered');
  dom.window.close();
});

// Scan time on the detail page. Three cases, because they are three
// different sentences and only one of them is the common one:
//
//   - several scans on record -> the last one, plus an average that
//     names how many scans it is actually over. "Avg over last 10"
//     printed above two samples would be a claim the page cannot
//     support, and an artifact registered yesterday has two samples.
//   - exactly one scan -> the duration alone. An average of one value
//     is that value, and printing it twice implies a baseline that does
//     not exist yet.
//   - never scanned -> a dash, not "0ms", which would read as a scan
//     that took no time.
test('the detail page shows the last scan duration and an average over however many scans it actually has', async () => {
  const artifacts = [
    // 2.0s, 4.0s, 6.0s -> last 6.0s, mean 4.0s over 3.
    Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'd1', scan_durations_ms: [2000, 4000, 6000] }),
    Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'd2', ref: 'once:1', scan_durations_ms: [1500] }),
    Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'd3', ref: 'never:1', last_scan_at: null }),
    // 2m 59.6s -- the case where rounding the seconds half renders the
    // impossible "2m 60s".
    Object.assign({}, SAMPLE_ARTIFACTS[0], { id: 'd4', ref: 'slow:1', scan_durations_ms: [179600] })
  ];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url) {
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage(artifacts);
      return errorResponse(404, {});
    }
  });

  await tick(20);
  const doc = dom.window.document;

  doc.querySelector('button[data-action="toggle"][data-id="d1"]').click();
  const many = doc.getElementById('detail-body').innerHTML;
  assert.match(many, /Scan time:<\/strong> 6\.0s \(avg 4\.0s over last 3\)/);

  doc.querySelector('button[data-action="toggle"][data-id="d2"]').click();
  const one = doc.getElementById('detail-body').innerHTML;
  assert.match(one, /Scan time:<\/strong> 1\.5s/);
  assert.doesNotMatch(one, /avg/, 'a single scan gets no average');

  doc.querySelector('button[data-action="toggle"][data-id="d3"]').click();
  const none = doc.getElementById('detail-body').innerHTML;
  assert.match(none, /Scan time:<\/strong> —/);
  assert.doesNotMatch(none, /0ms/, 'a never-scanned artifact must not read as an instant scan');

  doc.querySelector('button[data-action="toggle"][data-id="d4"]').click();
  const slow = doc.getElementById('detail-body').innerHTML;
  assert.match(slow, /Scan time:<\/strong> 2m 59s/);
  assert.doesNotMatch(slow, /60s/, 'the seconds half of a m/s duration can never reach 60');

  dom.window.close();
});

// ---------------------------------------------------------------------
// XSS canaries (L-new-1 / SEC-6). Every string this page renders through
// innerHTML can originate in a SCANNED artifact (CVE titles, package
// names, refs, SBOM purls, stage notes), so esc() on every interpolation
// is a security invariant, not a style. This drives each data-driven
// render path with every string field replaced by a canary that breaks
// out of both text and attribute context, then asserts nothing
// materialised. jsdom never loads images, so `onerror` would not fire
// even on a miss -- the decisive check is structural: no <img> and no
// on* attribute anywhere (the page itself has neither).
// ---------------------------------------------------------------------
const XSS = '"\'><img src=x onerror=window.__xss=1>';

// Keeps the fields the page branches or parses on (status/type enums,
// timestamps, numbers) so the render paths are actually taken; poisons
// every other string.
const XSS_KEEP = new Set(['type', 'status', 'created_at', 'updated_at', 'last_scan_at',
  'last_scan_error_at', 'first_seen_at', 'accepted_until', 'resolved_at', 'timestamp']);
function poison(v, key) {
  if (typeof v === 'string') return XSS_KEEP.has(key) ? v : XSS + v;
  if (Array.isArray(v)) return v.map((x) => poison(x, key));
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, x] of Object.entries(v)) out[k] = poison(x, k);
    return out;
  }
  return v;
}

function assertNoInjection(dom, where) {
  const doc = dom.window.document;
  assert.equal(doc.querySelectorAll('img').length, 0, `${where}: an <img> materialised from data`);
  const onAttr = [...doc.querySelectorAll('*')].find((el) =>
    [...el.attributes].some((a) => a.name.startsWith('on')));
  assert.equal(onAttr, undefined, `${where}: an on* attribute materialised: ${onAttr && onAttr.outerHTML.slice(0, 200)}`);
  assert.equal(dom.window.__xss, undefined, `${where}: canary script ran`);
}

const XSS_ARTIFACT = poison({
  id: 'x1', // plain, so the detail route resolves; finding ids below are poisoned
  ref: 'ghcr.io/acme/app:1', source_ref: 'docker.io/acme/app:1', type: 'image', status: 'scanned',
  digest: 'sha256:abc', current_stage: 'scan', maintainer_team: 'team', maintainer_email: 'a@b.c',
  provenance: 'verified', provenance_trust_root: 'root', last_scan_failure_reason: 'scan_crashed',
  last_scan_errors: ['scanner exploded'], has_sbom: true, has_sarif: true, unsafe: false,
  stage_history: [{ stage: 'scan', timestamp: '2026-07-19T10:05:00Z', note: 'CI job' }],
  cve_findings: [{ id: 'CVE-2024-1', severity: 'high', title: 'openssl', source: 'trivy', status: 'open',
    justification: 'not_affected', acceptance_reason: 'reason', accepted_by: 'ops',
    accepted_until: '2027-01-01T00:00:00Z', first_seen_at: '2026-07-19T10:05:00Z' }],
  malware_findings: [{ id: 'eicar', severity: 'critical', title: 'Eicar', source: 'clamav' }],
  misconfiguration_findings: [{ id: 'KSV001', severity: 'medium', title: 'root user', source: 'trivy' }],
  secret_findings: [{ id: 'aws-key', severity: 'high', title: 'AWS key', source: 'trivy' }],
  other_findings: [{ id: 'unsigned', severity: 'high', title: 'no signature', source: 'cosign' }],
  created_at: '2026-07-19T09:00:00Z', updated_at: '2026-07-19T10:05:00Z', last_scan_at: '2026-07-19T10:05:00Z'
});
XSS_ARTIFACT.id = 'x1';
XSS_ARTIFACT.type = 'image';

function xssFetch(url) {
  if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(poison({ stages: ['build', 'scan'] }));
  if (url.endsWith('/api/v1/stats')) {
    return jsonResponse({ total: 1, by_status: { scanned: 1 }, by_type: { image: 1 },
      with_findings: { cve: 1 }, by_stage: { [XSS + 'scan']: 1 } });
  }
  if (/\/artifacts\/x1\/policy/.test(url)) {
    return jsonResponse(poison({ pass: false, configured: true,
      violations: [{ rule: 'maxSeverity', detail: 'too severe', finding_id: 'CVE-2024-1' }] }));
  }
  if (/\/artifacts\/x1\/components\/diff/.test(url)) {
    return jsonResponse(poison({ from: 'sha256:old', to: 'sha256:new',
      added: [{ name: 'libfoo', version: '1', purl: 'pkg:apk/libfoo@1' }],
      removed: [{ name: 'libbar', version: '2', purl: 'pkg:apk/libbar@2' }],
      version_changed: [{ name: 'libbaz', from: '1', to: '2', purl: 'pkg:apk/libbaz' }] }));
  }
  if (url.indexOf('/api/v1/components?q=') !== -1) {
    if (url.indexOf('nomatch') !== -1) return jsonResponse({ total: 0, packages: [] });
    return jsonResponse({ total: 5, packages: poison([{ purl: 'pkg:apk/openssl@3', name: 'openssl',
      version: '3', licenses: 'MIT' }]).map((p) => ({ ...p, artifacts: 1 })) });
  }
  if (url.indexOf('/api/v1/components?purl=') !== -1) return jsonResponse([XSS_ARTIFACT]);
  if (url.indexOf('/api/v1/findings?q=') !== -1) {
    return jsonResponse({ total: 3, findings: poison([{ id: 'CVE-2024-1', severity: 'high', title: 'openssl' }])
      .map((f) => ({ ...f, artifacts: 2 })) });
  }
  if (/\/api\/v1\/findings\/.+\/artifacts/.test(url)) return jsonResponse([XSS_ARTIFACT]);
  if (isArtifactsList(url)) return artifactsPage([XSS_ARTIFACT]);
  return errorResponse(404, {});
}

test('XSS canaries: list, stage strip, filter empty-state and detail page render scanned strings as text', async () => {
  const dom = buildDom({ url: 'http://localhost:30301/', fetchImpl: xssFetch });
  await tick(20);
  const doc = dom.window.document;

  assert.equal(doc.querySelectorAll('#artifact-rows tr[data-id]').length, 1, 'the poisoned row rendered');
  assert.ok(doc.getElementById('artifact-rows').textContent.includes('onerror=window.__xss'),
    'the canary is shown as text, not dropped');
  assert.ok(doc.getElementById('stages').textContent.includes('onerror'), 'stage names rendered as text');
  assertNoInjection(dom, 'list + stage strip');

  const search = doc.getElementById('search-input');
  search.value = XSS + 'nothing-matches-this';
  search.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  await tick(20);
  assertNoInjection(dom, 'filter empty-state');
  search.value = '';
  search.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  await tick(20);

  dom.window.location.hash = '#/artifacts/x1';
  await tick(60);
  assert.equal(doc.getElementById('detail-view').hidden, false, 'detail page opened');
  const body = doc.getElementById('detail-body').textContent;
  assert.ok(body.includes('onerror=window.__xss'), 'detail page shows the canary as text');
  assertNoInjection(dom, 'detail page + policy badge + component diff');

  dom.window.close();
});

test('XSS canaries: component and finding pickers, and all four search notes, render scanned strings as text', async () => {
  const dom = buildDom({ url: 'http://localhost:30301/', fetchImpl: xssFetch });
  await tick(20);
  const doc = dom.window.document;
  const componentBox = doc.getElementById('component-input');
  const findingBox = doc.getElementById('finding-input');

  componentBox.value = XSS + 'nomatch';
  componentBox.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);
  assert.ok(doc.getElementById('component-picker').textContent.includes('onerror'), 'empty-picker message shows the term');
  assertNoInjection(dom, 'component picker, no matches');

  componentBox.value = XSS + 'openssl';
  componentBox.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);
  assert.equal(doc.querySelectorAll('.pkg-row').length, 1, 'poisoned package row rendered');
  assertNoInjection(dom, 'component picker + query note');

  doc.querySelector('[data-action="pick-component"]').click();
  await tick(20);
  assert.ok(doc.getElementById('search-note').textContent.includes('onerror'), 'purl note shows the canary');
  assertNoInjection(dom, 'component purl note + rows');

  findingBox.value = XSS + 'openssl';
  findingBox.dispatchEvent(new dom.window.Event('change', { bubbles: true }));
  await tick(20);
  assert.equal(doc.querySelectorAll('[data-action="pick-finding"]').length, 1, 'poisoned finding row rendered');
  assertNoInjection(dom, 'finding picker + query note');

  doc.querySelector('[data-action="pick-finding"]').click();
  await tick(20);
  assert.ok(doc.getElementById('search-note').textContent.includes('onerror'), 'finding-id note shows the canary');
  assertNoInjection(dom, 'finding id note + rows');

  dom.window.close();
});

// S-10: a key an OLDER build saved to localStorage is deleted on load,
// not honoured and not migrated.
test('a key left in localStorage by an older build is deleted on load and never sent', async () => {
  const calls = [];
  const dom = buildDom({
    url: 'http://localhost:30301/',
    fetchImpl(url, opts) {
      calls.push({ url, headers: (opts && opts.headers) || {} });
      if (url.endsWith('/api/v1/pipeline/stages')) return jsonResponse(SAMPLE_STAGES);
      if (url.endsWith('/api/v1/stats')) return jsonResponse(SAMPLE_STATS);
      if (isArtifactsList(url)) return artifactsPage([]);
      return errorResponse(404, {});
    },
    beforeParseExtra(window) {
      window.localStorage.setItem('scm-api-key', 'stale-persisted-key');
      window.localStorage.setItem('scm-api-base', 'http://stale-host:30300');
    }
  });

  await tick(20);
  assert.equal(dom.window.localStorage.getItem('scm-api-key'), null, 'the persisted key is removed');
  assert.equal(dom.window.localStorage.getItem('scm-api-base'), null, 'the persisted address is removed');
  assert.ok(calls.length > 0, 'expected at least one fetch call');
  for (const c of calls) {
    assert.ok(!c.headers['Authorization'], 'a stale persisted key must not be sent');
    assert.equal(c.url.indexOf('http://stale-host'), -1, 'a stale persisted address must not be used');
  }
  dom.window.close();
});
