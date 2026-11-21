// Regression test for the SMB "Sensitive file selection" panel.
//
// Two defects are covered:
//   1. The category catalog loaded without re-rendering, so the panel stayed on
//      "Loading categories…" whenever the scan list was empty.
//   2. Any focus inside #smb-scan-form blocked re-render; clicking the <details>
//      summary focuses the summary and froze the view permanently.
//
// The report actions are also covered: the PDF report is a binary download and
// must use the token-bearing fetch path rather than an anchor.
//
// Run with: node tools/test-smb-categories.cjs
'use strict';

const fs = require('fs');
const path = require('path');

const source = fs.readFileSync(
  path.join(__dirname, '..', 'ui', 'smb-scan.js'),
  'utf8'
);

const CATALOG = {
  categories: [
    {
      id: 'cloud_credentials',
      rules: 3,
      severity: 'critical',
      group: 'credentials',
      downloads_under_secrets_policy: true,
    },
    {
      id: 'private_key_material',
      rules: 2,
      severity: 'critical',
      group: 'keys',
      downloads_under_secrets_policy: true,
    },
    {
      id: 'database_export',
      rules: 4,
      severity: 'medium',
      group: 'data',
      downloads_under_secrets_policy: false,
    },
  ],
  custom: { max_terms: 32, max_term_bytes: 64, max_content_reads: 500 },
};

function harness({ catalogFails = false, activeElement = null, fetchOk = true } = {}) {
  const calls = [];
  const toasts = [];
  const fetches = [];
  const stubs = {
    state: { settings: { language: 'en' } },
    page: 'smb-scan',
    token: 'session-token',
    icon: name => `<svg data-icon="${name}"></svg>`,
    esc: value => String(value ?? ''),
    attr: value => String(value ?? ''),
    tr: value => value,
    date: value => String(value),
    badge: value => `<span class="badge">${value}</span>`,
    table: (_headers, rows) => `<table>${rows}</table>`,
    button: (action, label) => `<button data-action="${action}">${label}</button>`,
    heading: title => `<h1>${title}</h1>`,
    showDialog: () => {},
    dialog: { open: false, close() {} },
    dialogHeader: title => `<h2>${title}</h2>`,
    toast: message => toasts.push(message),
    content: { contains: () => false },
    render: () => calls.push('render'),
    currentWorkspaceId: () => 'ws-1',
    fetch: async (url, options) => {
      fetches.push({ url, options });
      return fetchOk
        ? { ok: true, blob: async () => new Blob(['%PDF-1.7']) }
        : { ok: false, text: async () => 'PDF rendering requires Chromium.' };
    },
    URL: { createObjectURL: () => 'blob:fixture', revokeObjectURL: () => {} },
    api: async url => {
      calls.push(url);
      if (url === '/api/smb-scan/categories') {
        if (catalogFails) throw new Error('Category catalog unavailable');
        return CATALOG;
      }
      if (url === '/api/smb-scan/scans') return { scans: [], root: '/tmp/evidence' };
      throw new Error(`Unexpected API call: ${url}`);
    },
    document: {
      activeElement,
      addEventListener() {},
      querySelectorAll: () => [],
      getElementById: () => null,
      body: { append() {} },
      createElement: () => ({ click() {}, remove() {} }),
    },
  };
  const factory = new Function(
    ...Object.keys(stubs),
    `${source}
     return { smbScanView, smbScanRefresh, smbScanCategoryOptions, smbScanHasEditableFocus,
              smbScanActive, smbScanText, smbScanShareAccess, smbScanAclStatus,
              smbScanForm, smbScanPresets, smbScanGroupLabel, smbScanResults, smbScanAction,
              smbScanSelect: (id, detail) => { smbScanSelected = id; smbScanDetail = detail; },
              smbScanCategories: () => smbScanCategories };`
  );
  const module = factory(...Object.values(stubs));
  return { module, calls, toasts, fetches };
}

function flush() {
  return new Promise(resolve => setTimeout(resolve, 0));
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function main() {
  // 1. First paint shows the loading state; the view's own refresh must
  //    re-render once the catalog arrives even though the scan list is empty.
  {
    const { module, calls } = harness();
    const firstPaint = module.smbScanView();
    assert(
      firstPaint.includes('Loading categories'),
      'first paint should show the loading placeholder'
    );
    // The view starts the refresh itself; let its promise chain settle.
    await flush();
    assert(
      calls.filter(call => call === 'render').length >= 1,
      `catalog load must re-render, saw ${JSON.stringify(calls)}`
    );
    const options = module.smbScanCategoryOptions();
    for (const entry of CATALOG.categories) {
      assert(
        options.includes(`value="${entry.id}"`),
        `rendered options must include ${entry.id}`
      );
    }
    assert(
      (options.match(/checked/g) || []).length === CATALOG.categories.length,
      'every category is selected by default'
    );
    assert(
      !options.includes('Loading categories'),
      'placeholder must be replaced by the list'
    );
  }

  // 2. Clicking a <details> summary focuses it; that must not block rendering.
  {
    const summary = {
      closest: () => ({}),
      matches: selector => !'input, textarea, select'.includes(selector),
      tagName: 'SUMMARY',
    };
    const { module } = harness({ activeElement: summary });
    assert(
      module.smbScanHasEditableFocus() === false,
      'summary focus must not count as an edit'
    );
    const input = { closest: () => ({}), matches: () => true, tagName: 'INPUT' };
    const editing = harness({ activeElement: input });
    assert(
      editing.module.smbScanHasEditableFocus() === true,
      'input focus must still protect the draft'
    );
  }

  // 3. A catalog failure surfaces an error with a retry control, not a spinner.
  {
    const { module } = harness({ catalogFails: true });
    await module.smbScanRefresh(true);
    await flush();
    const options = module.smbScanCategoryOptions();
    assert(
      options.includes('Category catalog unavailable'),
      'catalog failure must be visible'
    );
    assert(
      options.includes('data-action="smb-scan-categories-retry"'),
      'catalog failure must offer a retry action'
    );
    assert(!options.includes('Loading categories'), 'no permanent placeholder');
  }

  // 4. Categories render grouped with presets, severity floor, download policy
  //    and exclusion fields.
  {
    const { module } = harness();
    await module.smbScanRefresh(true);
    const form = module.smbScanForm();
    for (const needle of [
      'class="smb-category-group"',
      'data-group="credentials"',
      'data-group="keys"',
      'data-group="data"',
      'id="smb-scan-min-severity"',
      'name="download_policy"',
      'name="exclude_keywords"',
      'name="exclude_extensions"',
      'data-action="smb-scan-preset"',
      'data-action="smb-scan-group-toggle"',
    ]) {
      assert(form.includes(needle), `form must include ${needle}`);
    }
    assert(
      (form.match(/data-preset=/g) || []).length === module.smbScanPresets.length,
      'every preset must render'
    );
    // Only categories that the backend treats as secrets carry the "secret" hint.
    const dataRow = form.slice(form.indexOf('value="database_export"'));
    assert(
      !/secret/.test(dataRow.slice(0, 240)),
      'a data export must not be labelled a secret'
    );
    const credentialRow = form.slice(form.indexOf('value="cloud_credentials"'));
    assert(
      /secret/.test(credentialRow.slice(0, 240)),
      'a credential class must be labelled a secret'
    );
  }

  // 5. Share access analysis renders session rights, DACL entries and findings.
  {
    const { module } = harness();
    const share = {
      name: 'Public',
      maximal_access: 0x1f01ff,
      rights: ['read', 'write', 'delete'],
      acl_status: 'observed',
      aces: [
        { sid: 'S-1-1-0', principal: 'Everyone', mask: 0x2, allow: true, inherited: false },
        { sid: 'S-1-5-21-1-2-3-1001', principal: '', mask: 0x120089, allow: true, inherited: true },
      ],
      access_findings: [
        {
          id: 'smb-acl-world-writable',
          severity: 'critical',
          title: 'Share grants write access to Everyone',
          evidence: 'DACL allows Everyone mask 0x00000002 (write).',
        },
      ],
    };
    const html = module.smbScanShareAccess(share);
    for (const needle of [
      'Share grants write access to Everyone',
      'smb-acl-world-writable',
      'DACL reviewed',
      'S-1-1-0',
      'S-1-5-21-1-2-3-1001',
      'read, write, delete',
      '0x1f01ff',
    ]) {
      assert(html.includes(needle), `share access view must include ${needle}`);
    }
    assert(
      module.smbScanAclStatus('denied') === 'DACL not readable',
      'a denied DACL read must be labelled, not hidden'
    );

    const clean = module.smbScanShareAccess({
      name: 'Finance',
      rights: ['read'],
      acl_status: 'denied',
      aces: [],
      access_findings: [],
    });
    assert(
      clean.includes('DACL not readable'),
      'denied ACL must be visible as not reviewed'
    );
    assert(
      clean.includes('No share-permission finding'),
      'an empty finding list must not be presented as a clean DACL'
    );
  }

  // 6. The PDF report is a binary download: the view must request it with the
  //    session token instead of linking an anchor, and surface a render error.
  {
    const { module, fetches } = harness();
    module.smbScanSelect('smb-1', {
      id: 'smb-1',
      name: 'Fixture',
      status: 'completed',
      auth: 'guest',
      targets: [],
      totals: {},
      hosts: [],
    });
    const view = module.smbScanResults();
    assert(
      view.includes('data-action="smb-scan-pdf"'),
      'the report actions must offer the PDF report'
    );
    assert(
      module.smbScanAction({ dataset: { action: 'smb-scan-pdf' } }) === true,
      'the PDF action must be handled'
    );
    await flush();
    assert(fetches.length === 1, `expected one fetch, saw ${fetches.length}`);
    assert(
      fetches[0].url === '/api/smb-scan/report.pdf?id=smb-1&workspace=ws-1',
      `unexpected PDF route ${fetches[0].url}`
    );
    assert(
      fetches[0].options.headers['X-Cumo-Token'] === 'session-token',
      'the PDF download must carry the session token'
    );
  }

  {
    const { module, toasts } = harness({ fetchOk: false });
    module.smbScanSelect('smb-1', { id: 'smb-1', status: 'completed', auth: 'guest', targets: [], totals: {}, hosts: [] });
    module.smbScanAction({ dataset: { action: 'smb-scan-pdf' } });
    await flush();
    assert(
      toasts.includes('PDF rendering requires Chromium.'),
      `a PDF render failure must be shown, saw ${JSON.stringify(toasts)}`
    );
  }

  console.log('smb categories regression test: ok');
}

main().catch(error => {
  console.error(`smb categories regression test: FAILED — ${error.message}`);
  process.exit(1);
});
