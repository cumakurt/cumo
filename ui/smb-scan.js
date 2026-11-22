// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Standalone SMB share scanner workspace. The module owns its own state,
// polling and reports; it never participates in scan tasks or the workspace
// asset model. Evidence download links point at /smb-files/<scan>/<finding>.
let smbScanList = [];
let smbScanListRoot = '';
let smbScanSelected = '';
let smbScanDetail = null;
let smbScanQuery = null;
let smbScanBusy = false;
let smbScanLoading = false;
let smbScanMessage = '';
let smbScanLast = 0;
let smbScanTimer = null;
let smbScanOffset = 0;
let smbScanWorkspace = '';
let smbScanFilters = { text: '', host: '', share: '', severity: '', category: '', extension: '' };
let smbScanCategories = null;
let smbScanCategorySelection = null;
let smbScanCategoryError = '';
// Findings the operator checked for the Operations work queue. Keyed by the
// stable identity the bridge uses, so polling or paging never loses a choice.
let smbScanCaseSelection = new Map();
let smbScanCaseScanId = '';

function smbScanText(en, tr) {
  return state.settings.language === 'tr' ? tr : en;
}

const smbScanStatusLabels = {
  queued: ['Queued', 'Sırada'],
  running: ['Running', 'Çalışıyor'],
  cancelling: ['Cancelling', 'İptal ediliyor'],
  cancelled: ['Cancelled', 'İptal edildi'],
  completed: ['Completed', 'Tamamlandı'],
  failed: ['Failed', 'Başarısız'],
  interrupted: ['Interrupted', 'Kesildi'],
  skipped: ['Skipped', 'Atlandı'],
};

function smbScanStatus(status) {
  const labels = smbScanStatusLabels[status];
  return labels ? smbScanText(labels[0], labels[1]) : String(status || '—');
}

function smbScanSeverity(value) {
  const labels = { critical: ['Critical', 'Kritik'], high: ['High', 'Yüksek'], medium: ['Medium', 'Orta'] };
  const labelsForValue = labels[value];
  return labelsForValue ? smbScanText(labelsForValue[0], labelsForValue[1]) : String(value);
}

const smbScanCategoryLabels = {
  sensitive_document: ['Sensitive documents', 'Hassas belgeler'],
  cloud_credentials: ['Cloud credentials', 'Bulut kimlik bilgileri'],
  kubernetes_config: ['Kubernetes configuration', 'Kubernetes yapılandırması'],
  container_credentials: ['Container credentials', 'Konteyner kimlik bilgileri'],
  ssh_material: ['SSH material', 'SSH materyali'],
  pgp_material: ['PGP material', 'PGP materyali'],
  git_credentials: ['Git credentials', 'Git kimlik bilgileri'],
  netrc_credentials: ['.netrc credentials', '.netrc kimlik bilgileri'],
  database_credentials: ['Database credentials', 'Veritabanı kimlik bilgileri'],
  package_registry_token: ['Package registry token', 'Paket kayıt defteri jetonu'],
  environment_secrets: ['Environment secrets', 'Ortam değişkeni sırları'],
  registry_hive: ['Windows registry hive', 'Windows kayıt defteri kovanı'],
  directory_database: ['AD directory database', 'AD dizin veritabanı'],
  domain_policy: ['Domain policy files', 'Domain ilke dosyaları'],
  deployment_credentials: ['Deployment credentials', 'Kurulum kimlik bilgileri'],
  application_configuration: ['Application configuration', 'Uygulama yapılandırması'],
  private_key: ['Private keys by name', 'Ada göre özel anahtarlar'],
  private_key_material: ['Private key files', 'Özel anahtar dosyaları'],
  certificate_bundle: ['Certificate bundles', 'Sertifika paketleri'],
  password_database: ['Password databases', 'Parola veritabanları'],
  vpn_profile: ['VPN profiles', 'VPN profilleri'],
  unix_credentials: ['Unix account files', 'Unix hesap dosyaları'],
  credential_store: ['Credential stores', 'Kimlik deposu dosyaları'],
  backup_archive: ['Backup archives', 'Yedek arşivleri'],
  data_dump: ['Data dumps', 'Veri dökümleri'],
  database_export: ['Database exports', 'Veritabanı dışa aktarımları'],
  custom_match: ['Custom match', 'Özel eşleşme'],
};

const smbScanGroupLabels = {
  credentials: ['Credentials', 'Kimlik bilgileri'],
  keys: ['Keys and certificates', 'Anahtarlar ve sertifikalar'],
  identity: ['Identity databases', 'Kimlik veritabanları'],
  configuration: ['Configuration', 'Yapılandırma'],
  data: ['Data and backups', 'Veri ve yedekler'],
  custom: ['Custom matches', 'Özel eşleşmeler'],
  other: ['Other', 'Diğer'],
};

function smbScanGroupLabel(id) {
  const labels = smbScanGroupLabels[id];
  return labels ? smbScanText(labels[0], labels[1]) : String(id || '');
}

/// Selection presets. Every preset is expressed as a category set so the form
/// and the backend agree on exactly which rules run.
const smbScanPresets = [
  {
    id: 'all',
    label: ['Everything', 'Her şey'],
    groups: null,
  },
  {
    id: 'secrets',
    label: ['Credentials and keys', 'Kimlik bilgileri ve anahtarlar'],
    groups: ['credentials', 'keys'],
  },
  {
    id: 'identity',
    label: ['Identity databases', 'Kimlik veritabanları'],
    groups: ['identity'],
  },
  {
    id: 'data',
    label: ['Data and backups', 'Veri ve yedekler'],
    groups: ['data'],
  },
];

function smbScanCategoryLabel(id) {
  const labels = smbScanCategoryLabels[id];
  return labels ? smbScanText(labels[0], labels[1]) : String(id || '').replaceAll('_', ' ');
}

const smbScanAclStatusLabels = {
  observed: ['DACL reviewed', 'DACL incelendi'],
  denied: ['DACL not readable', 'DACL okunamadı'],
  unsupported: ['DACL unsupported', 'DACL desteklenmiyor'],
  not_requested: ['DACL not requested', 'DACL istenmedi'],
};

function smbScanAclStatus(status) {
  const labels = smbScanAclStatusLabels[status];
  return labels ? smbScanText(labels[0], labels[1]) : String(status || '—');
}

function smbScanBytes(value) {
  const bytes = Number(value || 0);
  if (bytes < 1024) return bytes + ' B';
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let size = bytes / 1024;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return size.toFixed(size >= 10 ? 0 : 1) + ' ' + units[index];
}

function smbScanActive(list) {
  return (list || []).some(scan => ['queued', 'running', 'cancelling'].includes(scan.status));
}

/// One key per stable finding identity. The backend lower-cases the same
/// components, so the checkbox state survives a host, share or path typed with
/// different letter case in a later scan.
function smbScanCaseKey(record) {
  return [record.kind, record.host, record.share, record.path || record.rule]
    .map(value => String(value || '').toLowerCase())
    .join('\n');
}

function smbScanCaseBox(record, label) {
  const selected = smbScanCaseSelection.has(smbScanCaseKey(record));
  return `<input type="checkbox" data-smb-case="${attr(JSON.stringify(record))}" ${selected ? 'checked' : ''} aria-label="${attr(label)}">`;
}

function smbScanCaseBar() {
  const count = smbScanCaseSelection.size;
  return `<div class="actions space-top">${button(
    'smb-scan-cases',
    smbScanText('Send selected findings to workflow', 'Seçili bulguları iş akışına aktar'),
    'tasks',
    false,
    count ? '' : 'disabled'
  )}<span class="muted" id="smb-case-count" role="status">${esc(count)} ${smbScanText('selected', 'seçili')}</span></div>`;
}

function smbScanSyncCaseSelection(input) {
  let record = null;
  try {
    record = JSON.parse(input.dataset.smbCase || 'null');
  } catch {
    return;
  }
  if (!record) return;
  const key = smbScanCaseKey(record);
  if (input.checked) smbScanCaseSelection.set(key, record);
  else smbScanCaseSelection.delete(key);
  const count = document.getElementById('smb-case-count');
  if (count) count.textContent = `${smbScanCaseSelection.size} ${smbScanText('selected', 'seçili')}`;
  const action = document.querySelector('[data-action="smb-scan-cases"]');
  if (action) action.disabled = !smbScanCaseSelection.size;
}

/// Open or refresh Operations cases for the checked findings. The SMB record
/// stays standalone; the bridge creates no task, asset or finding.
async function smbScanOpenCases(element) {
  if (!smbScanSelected || !smbScanCaseSelection.size) return;
  const records = Array.from(smbScanCaseSelection.values());
  const workspace = currentWorkspaceId();
  element.disabled = true;
  try {
    const result = await api('/api/smb-scan/cases', {
      id: smbScanSelected,
      files: records.filter(record => record.kind === 'file').map(record => ({ host: record.host, share: record.share, path: record.path })),
      access: records.filter(record => record.kind === 'access').map(record => ({ host: record.host, share: record.share, rule: record.rule })),
    });
    if (workspace !== currentWorkspaceId()) return;
    smbScanCaseSelection.clear();
    toast(
      smbScanText(
        `Workflow: ${result.created} new case(s), ${result.updated} already existed${result.skipped ? `, ${result.skipped} skipped` : ''}`,
        `İş akışı: ${result.created} yeni vaka, ${result.updated} zaten vardı${result.skipped ? `, ${result.skipped} atlandı` : ''}`
      )
    );
    await smbScanRefresh(true);
    smbScanRender(true);
  } catch (error) {
    toast(error.message);
  } finally {
    if (element.isConnected) element.disabled = !smbScanCaseSelection.size;
  }
}

function smbScanSchedule() {
  if (smbScanTimer !== null) return;
  smbScanTimer = setTimeout(() => {
    smbScanTimer = null;
    if (page === 'smb-scan') smbScanRefresh(true);
  }, 3000);
}

async function smbScanRefresh(force = false) {
  if (smbScanLoading) return;
  if (!force && Date.now() - smbScanLast < 3000) return;
  const workspace = currentWorkspaceId();
  smbScanLast = Date.now();
  smbScanLoading = true;
  let changed = false;
  try {
    if (page==='smb-scan'&&!smbScanCategories) {
      // The catalog gates the whole "Sensitive file selection" panel, so a first
      // load must re-render on its own: an empty scan list never changes otherwise.
      try {
        const catalog = await api('/api/smb-scan/categories');
        const entries = Array.isArray(catalog.categories) ? catalog.categories : [];
        if (!entries.length) throw new Error('The category catalog is empty.');
        smbScanCategories = entries;
        smbScanCategorySelection = new Set(entries.map(entry => entry.id));
        smbScanCategoryError = '';
      } catch (error) {
        smbScanCategoryError = error.message;
      }
      changed = true;
    }
    const listing = await api('/api/smb-scan/scans');
    if (workspace !== currentWorkspaceId()) return;
    changed = changed || JSON.stringify(listing.scans || []) !== JSON.stringify(smbScanList);
    smbScanList = listing.scans || [];
    smbScanListRoot = listing.root || '';
    smbScanWorkspace = workspace;
    if (!smbScanSelected && smbScanList.length) smbScanSelected = smbScanList[0].id;
    if (smbScanSelected && !smbScanList.some(scan => scan.id === smbScanSelected)) {
      smbScanSelected = smbScanList[0]?.id || '';
      smbScanDetail = null;
      smbScanQuery = null;
      changed = true;
    }
    if (page==='smb-scan'&&smbScanSelected) {
      const before = JSON.stringify([smbScanDetail, smbScanQuery]);
      await smbScanLoad();
      changed = changed || before !== JSON.stringify([smbScanDetail, smbScanQuery]);
    }
    if (smbScanActive(smbScanList)) smbScanSchedule();
  } catch (error) {
    if (workspace !== currentWorkspaceId()) return;
    smbScanMessage = error.message;
    changed = true;
  } finally {
    smbScanLoading = false;
  }
  if (changed && page === 'smb-scan') smbScanRender();
  if (changed && page === 'tasks') render();
}

function smbTasksPanel(){
  const rows=smbScanList.filter(scan=>matches(scan.name,scan.status,scan.username,scan.domain));
  if(!rows.length)return '';
  return `<section class="panel space-top"><div class="panel-header"><h2>${smbScanText('SMB scan tasks','SMB tarama görevleri')}</h2></div>${table(['Task','Status','Progress','Actions'],rows.map(scan=>{
    const active=['queued','running','cancelling'].includes(scan.status),target=`data-id="${attr(scan.id)}"`;
    return `<tr><td><strong>${esc(scan.name)}</strong></td><td>${esc(smbScanStatus(scan.status))}</td><td>${Number(scan.totals?.hosts||0)}/${Number(scan.targets||0)} ${smbScanText('targets','hedef')}</td><td><div class="actions">${button('smb-scan-task-open',smbScanText('Results','Sonuçlar'),'reports',false,target)}${active?button('smb-scan-cancel',tr('Stop scan'),'scan-stop',false,target):button('smb-scan-task-rerun',smbScanText('Run again','Yeniden tara'),'refresh',false,target)+(scan.resumable?button('smb-scan-resume',smbScanText('Resume scan','Taramayı sürdür'),'scan-start',false,target):'')+button('smb-scan-delete',smbScanText('Delete scan','Taramayı sil'),'trash',false,target)}</div></td></tr>`;
  }))}</section>`;
}

async function smbScanLoad() {
  if (!smbScanSelected) {
    smbScanDetail = null;
    smbScanQuery = null;
    return;
  }
  const workspace = currentWorkspaceId();
  const id = smbScanSelected;
  const [detail, query] = await Promise.all([
    api('/api/smb-scan/scan?id=' + encodeURIComponent(id)),
    api('/api/smb-scan/query', {
      id,
      ...smbScanFilters,
      offset: smbScanOffset,
      limit: 50,
    }),
  ]);
  if (workspace !== currentWorkspaceId() || id !== smbScanSelected) return;
  smbScanDetail = detail;
  smbScanQuery = query;
  smbScanMessage = '';
}

/// True only while the operator is editing a value. Clicking a `<details>`
/// summary or a button also takes focus inside the form and must never freeze
/// the view; that used to leave the category list stuck on "Loading categories…".
function smbScanHasEditableFocus() {
  const active = typeof document !== 'undefined' ? document.activeElement : null;
  if (!active || typeof active.closest !== 'function') return false;
  if (!active.closest('#smb-scan-form, #smb-scan-filters')) return false;
  return active.matches('input, textarea, select');
}

function smbScanRender(force = false) {
  if (page !== 'smb-scan' || smbScanLoading) return;
  if (!force && smbScanHasEditableFocus()) return;
  render();
}

function smbScanView() {
  const workspace = currentWorkspaceId();
  if ((smbScanWorkspace !== workspace || !smbScanLast) && !smbScanLoading) smbScanRefresh(true);
  return heading(
    'SMB scan',
    smbScanText(
      'Analyse SMB shares with guest, password, NT hash or Kerberos authentication and retain selected evidence locally.',
      'SMB paylaşımlarını guest, parola, NT hash veya Kerberos kimlik doğrulamasıyla analiz edin ve seçilen kanıtları yerel olarak saklayın.'
    ),
    button('smb-scan-refresh', smbScanText('Refresh', 'Yenile'), 'refresh')
  ) + smbScanForm() + smbScanRuns() + smbScanResults();
}

function smbScanForm() {
  return `<section class="panel space-top"><div class="panel-header"><h2>${smbScanText('New SMB scan', 'Yeni SMB taraması')}</h2><span class="badge outline">${smbScanText('445/tcp', '445/tcp')}</span></div>
  <form id="smb-scan-form" class="panel-body">
   <p>${smbScanText(
     'Targets are IP addresses, CIDR ranges or ranges. Guest mode uses the guest account with an empty password. Kerberos uses the kinit ticket in KRB5CCNAME, so no password is entered here. Supplied credentials stay in memory for this scan only; neither passwords nor hashes are written to the report.',
     'Hedefler IP adresi, CIDR veya aralık olabilir. Guest modu boş parolayla guest hesabını kullanır. Kerberos, KRB5CCNAME içindeki kinit biletini kullanır; burada parola girilmez. Girilen kimlik bilgileri yalnızca bu tarama boyunca bellekte kalır; parola veya hash rapora yazılmaz.'
   )}</p>
   <div class="field"><label for="smb-scan-name">${smbScanText('Scan name', 'Tarama adı')}</label><input id="smb-scan-name" name="name" maxlength="120" placeholder="${attr(smbScanText('File server review', 'Dosya sunucusu incelemesi'))}"></div>
   <div class="field"><label for="smb-scan-targets">${smbScanText('Targets', 'Hedefler')}</label><textarea id="smb-scan-targets" name="targets" required rows="3" spellcheck="false" placeholder="192.168.1.10&#10;192.168.1.0/24"></textarea><small>${smbScanText('Up to 4,096 addresses per scan. Port 445 must be reachable.', 'Tarama başına en fazla 4.096 adres. 445 portuna erişilebilir olmalıdır.')}</small></div>
   <div class="field-row">
    <div class="field"><label for="smb-scan-auth">${smbScanText('Authentication', 'Kimlik doğrulama')}</label><select id="smb-scan-auth" name="auth">
     <option value="guest">${smbScanText('Guest (empty password)', 'Guest (boş parola)')}</option>
     <option value="password">${smbScanText('Username and password', 'Kullanıcı adı ve parola')}</option>
     <option value="hash">${smbScanText('Pass the hash (NT hash)', 'Pass the hash (NT hash)')}</option>
     <option value="kerberos">${smbScanText('Kerberos (kinit ticket)', 'Kerberos (kinit bileti)')}</option>
    </select></div>
    <div class="field" data-smb-auth="password hash"><label for="smb-scan-user">${smbScanText('Username', 'Kullanıcı adı')}</label><input id="smb-scan-user" name="username" autocomplete="off" maxlength="256" spellcheck="false"></div>
   </div>
   <div class="field-row">
    <div class="field" data-smb-auth="password"><label for="smb-scan-password">${smbScanText('Password', 'Parola')}</label><input id="smb-scan-password" name="password" type="password" autocomplete="new-password" maxlength="4096"></div>
    <div class="field" data-smb-auth="hash"><label for="smb-scan-hash">${smbScanText('NT hash', 'NT hash')}</label><input id="smb-scan-hash" name="nt_hash" autocomplete="off" maxlength="65" spellcheck="false" placeholder="NTHASH or LMHASH:NTHASH"><small>${smbScanText('Use only with written authorization for this account.', 'Yalnızca bu hesap için yazılı yetkiniz varsa kullanın.')}</small></div>
    <div class="field" data-smb-auth="password hash"><label for="smb-scan-domain">${smbScanText('Domain', 'Domain')}</label><input id="smb-scan-domain" name="domain" maxlength="256" spellcheck="false" placeholder="WORKGROUP"></div>
   </div>
   <div class="field" data-smb-auth="kerberos"><small>${smbScanText('Uses the ticket cache named by KRB5CCNAME of the Cumo service (run kinit as that account first). The principal and realm are read from the ticket; no NTLM fallback is offered.', 'Cumo servisinin KRB5CCNAME ile belirtilen bilet önbelleğini kullanır (önce o hesapla kinit çalıştırın). Asıl ve alan adı bilete göre okunur; NTLM geri dönüşü sunulmaz.')}</small></div>
   <details data-view-key="smb-scan-options" class="space-top" open><summary>${smbScanText('Collection settings', 'Toplama ayarları')}</summary>
    <div class="field-row">
     <div class="field"><label for="smb-scan-depth">${smbScanText('Maximum directory depth', 'En fazla dizin derinliği')}</label><input id="smb-scan-depth" name="max_depth" type="number" min="0" max="8" value="3"></div>
     <div class="field"><label for="smb-scan-shares">${smbScanText('Only these shares (optional)', 'Yalnızca bu paylaşımlar (isteğe bağlı)')}</label><input id="smb-scan-shares" name="shares" maxlength="2048" spellcheck="false" placeholder="Finance, Projects"></div>
    </div>
    <div class="field-row">
     <div class="field"><label for="smb-scan-file-bytes">${smbScanText('Maximum download per file (MiB)', 'Dosya başına indirme sınırı (MiB)')}</label><input id="smb-scan-file-bytes" name="max_file_mib" type="number" min="1" max="32" value="8"></div>
     <div class="field"><label for="smb-scan-total-bytes">${smbScanText('Maximum download per scan (MiB)', 'Tarama başına indirme sınırı (MiB)')}</label><input id="smb-scan-total-bytes" name="max_total_mib" type="number" min="1" max="512" value="128"></div>
    </div>
    <label class="checkbox-label"><input type="checkbox" name="download" checked>${smbScanText('Download sensitive files to the local evidence store', 'Hassas dosyaları yerel kanıt deposuna indir')}</label>
    <label class="checkbox-label"><input type="checkbox" name="include_admin_shares">${smbScanText('Include administrative shares (C$, ADMIN$, …)', 'Yönetici paylaşımlarını dahil et (C$, ADMIN$, …)')}</label>
    <label class="checkbox-label"><input type="checkbox" name="review_acl" checked>${smbScanText('Review share permissions (DACL) for every principal', 'Paylaşım izinlerini (DACL) tüm asıllar için incele')}</label>
    <p class="muted">${smbScanText('Reads each share security descriptor when the account holds READ_CONTROL. A denied read is reported as not reviewed, never as clean.', 'Hesapta READ_CONTROL varsa her paylaşımın güvenlik tanımlayıcısını okur. Reddedilen okuma temiz değil, incelenmedi olarak raporlanır.')}</p>
    <p class="muted">${smbScanText('Content markers are recorded as labels, never as values.', 'İçerik işaretleri değer olarak değil etiket olarak kaydedilir.')}</p>
   </details>
   <details data-view-key="smb-scan-sensitive" class="space-top" open><summary>${smbScanText('Sensitive file selection', 'Hassas dosya seçimi')}</summary>
    <p class="muted">${smbScanText('Every category is selected by default. Clear a category to stop reporting it, or add your own keywords and extensions.', 'Varsayılan olarak tüm kategoriler seçilidir. Raporlanmasını istemediğiniz kategorinin işaretini kaldırın veya kendi kelime ve uzantılarınızı ekleyin.')}</p>
    <div class="actions">${smbScanPresets.map(preset => `<button class="button small" type="button" data-action="smb-scan-preset" data-preset="${attr(preset.id)}">${esc(smbScanText(preset.label[0], preset.label[1]))}</button>`).join('')}<button class="button small" type="button" data-action="smb-scan-categories-all">${smbScanText('Select all', 'Tümünü seç')}</button><button class="button small" type="button" data-action="smb-scan-categories-none">${smbScanText('Clear all', 'Tümünü temizle')}</button><span class="muted" id="smb-scan-category-count" role="status">${smbScanCategorySummary()}</span></div>
    <div id="smb-scan-categories" role="group" aria-label="${attr(smbScanText('Sensitive file categories', 'Hassas dosya kategorileri'))}">${smbScanCategoryOptions()}</div>
    <div class="field-row space-top">
     <div class="field"><label for="smb-scan-min-severity">${smbScanText('Minimum reported severity', 'En düşük raporlanan önem')}</label><select id="smb-scan-min-severity" name="min_severity">
      <option value="">${smbScanText('Everything (medium and above)', 'Her şey (medium ve üzeri)')}</option>
      <option value="high">${smbScanText('High and critical only', 'Yalnızca yüksek ve kritik')}</option>
      <option value="critical">${smbScanText('Critical only', 'Yalnızca kritik')}</option>
     </select><small>${smbScanText('Lower-severity matches are neither reported nor downloaded.', 'Düşük önemli eşleşmeler ne raporlanır ne indirilir.')}</small></div>
     <div class="field"><label for="smb-scan-download-policy">${smbScanText('Download policy', 'İndirme politikası')}</label><select id="smb-scan-download-policy" name="download_policy">
      <option value="all">${smbScanText('Download every matched file', 'Eşleşen her dosyayı indir')}</option>
      <option value="secrets">${smbScanText('Download credentials and keys only', 'Yalnızca kimlik bilgisi ve anahtarları indir')}</option>
      <option value="none">${smbScanText('Detect only, never download', 'Yalnızca tespit et, indirme')}</option>
     </select><small>${smbScanText('Detection is unaffected; the policy decides which matches are copied locally.', 'Tespit etkilenmez; politika hangi eşleşmelerin yerel kopyalanacağını belirler.')}</small></div>
    </div>
    <div class="field-row space-top">
     <div class="field"><label for="smb-scan-custom-keywords">${smbScanText('Custom keywords · one per line', 'Özel kelimeler · her satıra bir tane')}</label><textarea id="smb-scan-custom-keywords" name="custom_keywords" rows="2" maxlength="1024" spellcheck="false" placeholder="${attr(smbScanText('payroll, board-minutes, secret-project', 'bordro, yonetim-kurulu, gizli-proje'))}"></textarea><small>${smbScanText('Matched against the full share path, case-insensitively. Up to 32 terms of 64 bytes.', 'Paylaşım yolunun tamamında büyük/küçük harf duyarsız aranır. En fazla 32 terim, her biri 64 bayt.')}</small></div>
     <div class="field"><label for="smb-scan-custom-extensions">${smbScanText('Custom extensions · one per line', 'Özel uzantılar · her satıra bir tane')}</label><textarea id="smb-scan-custom-extensions" name="custom_extensions" rows="2" maxlength="1024" spellcheck="false" placeholder="${attr(smbScanText('kdbx, xlsx, dat', 'kdbx, xlsx, dat'))}"></textarea><small>${smbScanText('The leading dot is optional. Up to 32 extensions.', 'Baştaki nokta isteğe bağlıdır. En fazla 32 uzantı.')}</small></div>
    </div>
    <label class="checkbox-label"><input type="checkbox" name="custom_content" checked>${smbScanText('Check up to 64 KiB of text for classification labels, personal-data headers and custom keywords, including DOCX and XLSX', 'DOCX ve XLSX dahil, metnin ilk 64 KiB’ında sınıflandırma etiketlerini, kişisel veri başlıklarını ve özel kelimeleri denetle')}</label>
    <div class="field-row space-top">
     <div class="field"><label for="smb-scan-exclude-keywords">${smbScanText('Excluded paths · one per line', 'Hariç tutulan yollar · her satıra bir tane')}</label><textarea id="smb-scan-exclude-keywords" name="exclude_keywords" rows="2" maxlength="1024" spellcheck="false" placeholder="${attr(smbScanText('node_modules, */temp/*, ~$*', 'node_modules, */temp/*, ~$*'))}"></textarea><small>${smbScanText('Wildcards are supported. Excluded paths are never reported, read or downloaded. Up to 32 entries.', 'Joker karakterler desteklenir. Hariç tutulan yollar raporlanmaz, okunmaz, indirilmez. En fazla 32 kayıt.')}</small></div>
     <div class="field"><label for="smb-scan-exclude-extensions">${smbScanText('Excluded extensions · one per line', 'Hariç tutulan uzantılar · her satıra bir tane')}</label><textarea id="smb-scan-exclude-extensions" name="exclude_extensions" rows="2" maxlength="512" spellcheck="false" placeholder="${attr(smbScanText('log, tmp, ~', 'log, tmp, ~'))}"></textarea><small>${smbScanText('Noise control: skipped before classification and content search.', 'Gürültü kontrolü: sınıflandırma ve içerik aramasından önce atlanır.')}</small></div>
    </div>
    <p class="muted">${smbScanText('Custom matches are reported as a separate category. Content classification checks up to 500 files per host and stores labels only.', 'Özel eşleşmeler ayrı bir kategori olarak raporlanır. İçerik sınıflandırması hedef başına en fazla 500 dosyayı denetler ve yalnızca etiket saklar.')}</p>
   </details>
   <label class="checkbox-label"><input type="checkbox" name="authorized" required>${smbScanText('I am authorized to assess these SMB targets.', 'Bu SMB hedeflerini denetlemeye yetkiliyim.')}</label>
   <button class="button primary space-top" type="submit" ${smbScanBusy ? 'disabled' : ''}>${icon('scan-start')}${smbScanText('Start SMB scan', 'SMB taramasını başlat')}</button>
   <p id="smb-scan-status" role="status" aria-live="polite">${esc(smbScanMessage)}</p>
   <p class="muted">${smbScanListRoot ? esc(smbScanText('Evidence store', 'Kanıt deposu')) + ': ' + esc(smbScanListRoot) : ''}</p>
  </form></section>`;
}

function smbScanCategoryOptions() {
  if (!smbScanCategories) {
    if (smbScanCategoryError) {
      return `<div class="error-box">${esc(smbScanCategoryError)} ${button('smb-scan-categories-retry', smbScanText('Retry', 'Yeniden dene'), 'refresh')}</div>`;
    }
    return `<span class="muted">${smbScanText('Loading categories…', 'Kategoriler yükleniyor…')}</span>`;
  }
  const groups = smbScanCategories.reduce((map, entry) => {
    const group = entry.group || 'other';
    if (!map.has(group)) map.set(group, []);
    map.get(group).push(entry);
    return map;
  }, new Map());
  const order = ['credentials', 'keys', 'identity', 'configuration', 'data', 'custom', 'other'];
  return order
    .filter(group => groups.has(group))
    .map(group => {
      const entries = groups.get(group);
      const rows = entries
        .map(entry => {
          const checked = !smbScanCategorySelection || smbScanCategorySelection.has(entry.id);
          return `<label class="checkbox-label"><input type="checkbox" name="category" value="${attr(entry.id)}" data-group="${attr(group)}" ${checked ? 'checked' : ''}><span>${esc(smbScanCategoryLabel(entry.id))}<small>${esc(entry.rules)} ${smbScanText('rules', 'kural')} · ${esc(smbScanSeverity(entry.severity))}${entry.downloads_under_secrets_policy ? ' · ' + esc(smbScanText('secret', 'sır')) : ''}</small></span></label>`;
        })
        .join('');
      return `<fieldset class="smb-category-group" data-group="${attr(group)}">
        <legend>${esc(smbScanGroupLabel(group))} <span class="muted">${entries.length}</span>
          <button class="button small" type="button" data-action="smb-scan-group-toggle" data-group="${attr(group)}">${smbScanText('Toggle', 'Değiştir')}</button>
        </legend>
        <div class="rule-choices">${rows}</div>
      </fieldset>`;
    })
    .join('');
}

function smbScanCategorySummary() {
  if (!smbScanCategories) return '';
  const selected = smbScanCategories.filter(entry => !smbScanCategorySelection || smbScanCategorySelection.has(entry.id));
  const rules = selected.reduce((sum, entry) => sum + Number(entry.rules || 0), 0);
  const secrets = selected.filter(entry => entry.downloads_under_secrets_policy).length;
  return `${selected.length} / ${smbScanCategories.length} ${smbScanText('categories', 'kategori')} · ${rules} ${smbScanText('rules', 'kural')} · ${secrets} ${smbScanText('secret classes', 'sır sınıfı')}`;
}

function smbScanRuns() {
  if (!smbScanList.length) {
    return `<section class="panel space-top"><div class="panel-header"><h2>${smbScanText('SMB scans', 'SMB taramaları')}</h2></div><div class="panel-body"><p class="muted">${smbScanText('No SMB scan has been recorded yet.', 'Henüz kayıtlı SMB taraması yok.')}</p></div></section>`;
  }
  const rows = smbScanList.map(scan => {
    const totals = scan.totals || {};
    const selected = scan.id === smbScanSelected;
    return `<tr class="${selected ? 'selected' : ''}">
     <td><strong>${esc(scan.name)}</strong><br><span class="muted mono">${esc(scan.id)}</span></td>
     <td>${badge(scan.status)}</td>
     <td>${esc(Number(scan.targets || 0))}</td>
     <td>${esc(Number(totals.shares || 0))}</td>
     <td>${esc(Number(totals.findings || 0))}</td>
     <td>${esc(Number(totals.downloaded || 0))}<br><span class="muted">${smbScanBytes(totals.downloaded_bytes)}</span></td>
     <td>${esc(date(scan.created_at))}</td>
     <td><div class="actions">
      ${button('smb-scan-open', smbScanText('Open', 'Aç'), 'arrow', false, `data-id="${attr(scan.id)}"`)}
      ${['queued', 'running'].includes(scan.status) ? button('smb-scan-cancel', smbScanText('Cancel', 'İptal'), 'scan-stop', false, `data-id="${attr(scan.id)}"`) : ''}
      ${scan.resumable ? button('smb-scan-resume', smbScanText('Resume', 'Sürdür'), 'scan-start', false, `data-id="${attr(scan.id)}"`) : ''}
      ${['queued', 'running', 'cancelling'].includes(scan.status) ? '' : button('smb-scan-delete', smbScanText('Delete', 'Sil'), 'trash', false, `data-id="${attr(scan.id)}"`)}
     </div></td>
    </tr>`;
  });
  return `<section class="panel space-top"><div class="panel-header"><h2>${smbScanText('SMB scans', 'SMB taramaları')}</h2><div class="actions"><span class="badge outline">${smbScanList.length}</span>
    <button class="button small" type="button" data-action="smb-scan-prune-open">${icon('trash')}${smbScanText('Prune evidence', 'Kanıtları buda')}</button></div></div>
   <div class="panel-body">${table([
     smbScanText('Scan', 'Tarama'),
     smbScanText('Status', 'Durum'),
     smbScanText('Targets', 'Hedef'),
     smbScanText('Shares', 'Paylaşım'),
     smbScanText('Findings', 'Bulgular'),
     smbScanText('Saved', 'Kaydedilen'),
     smbScanText('Created', 'Oluşturma'),
     '',
   ], rows, 'record-table')}</div></section>`;
}

function smbScanResults() {
  if (smbScanCaseScanId !== smbScanSelected) {
    smbScanCaseSelection.clear();
    smbScanCaseScanId = smbScanSelected;
  }
  if (!smbScanSelected) return '';
  const scan = smbScanDetail && smbScanDetail.id === smbScanSelected ? smbScanDetail : null;
  const query = smbScanQuery && smbScanQuery.scan && smbScanQuery.scan.id === smbScanSelected ? smbScanQuery : null;
  if (!scan) {
    return `<section class="panel space-top"><div class="panel-body"><p class="muted">${smbScanText('Loading scan results…', 'Tarama sonuçları yükleniyor…')}</p></div></section>`;
  }
  const totals = scan.totals || {};
  const schedulable = ['guest', 'kerberos'].includes(scan.auth);
  const scheduleReason = smbScanText(
    'Only guest and Kerberos scans can be scheduled because password and NT hash secrets are never stored.',
    'Yalnızca guest ve Kerberos taramaları zamanlanabilir; parola ve NT hash sırları hiçbir zaman saklanmaz.'
  );
  const stats = [
    [smbScanText('Hosts', 'Sunucular'), `${totals.completed_hosts || 0}/${totals.hosts || 0}`],
    [smbScanText('Shares', 'Paylaşımlar'), totals.shares || 0],
    [smbScanText('Directories', 'Dizinler'), totals.directories || 0],
    [smbScanText('Files seen', 'Görülen dosyalar'), totals.files || 0],
    [smbScanText('Findings', 'Bulgular'), totals.findings || 0],
    [smbScanText('Access findings', 'Erişim bulguları'), totals.access_findings || 0],
    [smbScanText('Downloads', 'İndirmeler'), `${totals.downloaded || 0} · ${smbScanBytes(totals.downloaded_bytes)}`],
  ].map(([label, value]) => `<div class="stat"><span class="stat-top">${esc(label)}</span><strong>${esc(typeof value === 'number' ? value.toLocaleString() : value)}</strong></div>`).join('');
  return `<section class="panel space-top"><div class="panel-header"><h2>${esc(scan.name)}</h2>
   <div class="actions">${badge(scan.status)}
    ${button('smb-scan-report', smbScanText('HTML report', 'HTML rapor'), 'reports')}
    ${button('smb-scan-pdf', smbScanText('PDF report', 'PDF rapor'), 'download')}
    ${button('smb-scan-sarif', smbScanText('SARIF', 'SARIF'), 'download')}
    ${button('smb-scan-schedule', smbScanText('Schedule this scan', 'Bu taramayı zamanla'), 'clock', false, schedulable ? '' : `disabled title="${attr(scheduleReason)}"`)}
    ${button('smb-scan-compare', smbScanText('Compare', 'Karşılaştır'), 'compare')}
    ${button('smb-scan-json', smbScanText('Export JSON', 'JSON indir'), 'download')}
    ${button('smb-scan-csv', smbScanText('Export CSV', 'CSV indir'), 'download')}
    ${button('smb-scan-close', smbScanText('Close', 'Kapat'), 'close')}</div></div>
   <div class="panel-body">
    <p class="muted">${esc(scan.auth)} · ${esc(scan.username || 'guest')}${scan.domain ? ' · ' + esc(scan.domain) : ''} · ${scan.targets.length} ${smbScanText('targets', 'hedef')} · ${esc(date(scan.created_at))}${scan.error ? ' · ' + esc(scan.error) : ''}</p>
    <p class="muted">${scan.evidence_encrypted === false
      ? smbScanText('Evidence stored as plaintext (recorded before at-rest protection).', 'Kanıtlar düz metin olarak saklandı (dinlenme korumasından önce kaydedilmiş).')
      : smbScanText('Evidence sealed with AES-256-GCM at rest; downloads decrypt in memory.', 'Kanıtlar dinlenmede AES-256-GCM ile mühürlendi; indirmeler bellekte çözülür.')}</p>
    ${schedulable ? '' : `<p class="muted">${esc(scheduleReason)}</p>`}
    <p class="muted">${smbScanText('Categories', 'Kategoriler')}: ${esc((scan.categories || []).length)}/${esc(smbScanCategories ? smbScanCategories.length : (scan.categories || []).length)}${(scan.custom_keywords || []).length || (scan.custom_extensions || []).length ? ' · ' + smbScanText('custom terms', 'özel terim') + ': ' + esc([...(scan.custom_keywords || []), ...(scan.custom_extensions || [])].map(value => value).join(', ')) : ''}${scan.custom_content ? ' · ' + smbScanText('content keyword search', 'içerik kelime araması') : ''}</p>
    <p class="muted">${smbScanText('Download policy', 'İndirme politikası')}: ${esc(scan.download_policy || 'all')}${scan.min_severity ? ' · ' + smbScanText('minimum severity', 'en düşük önem') + ': ' + esc(scan.min_severity) : ''}${(scan.exclude_keywords || []).length || (scan.exclude_extensions || []).length ? ' · ' + smbScanText('excluded', 'hariç') + ': ' + esc([...(scan.exclude_keywords || []), ...(scan.exclude_extensions || []).map(value => '*.' + value)].join(', ')) : ''}</p>
    ${totals.truncated ? `<p class="notice"><span>${smbScanText('One or more shares exceeded the entry or finding limit. The report is bounded and may be incomplete.', 'Bir veya daha fazla paylaşım giriş veya bulgu sınırını aştı. Rapor sınırlıdır ve eksik olabilir.')}</span></p>` : ''}
    <div class="stats">${stats}</div>
    ${Number(totals.failed_hosts || 0) > 0 ? `<p class="notice"><span>${smbScanText(
      `${totals.failed_hosts} host(s) could not be reached; their shares are not covered by this scan.`,
      `${totals.failed_hosts} sunucuya ulaşılamadı; bu sunucuların paylaşımları taranmadı.`
    )}</span></p>` : ''}
    ${smbScanCaseBar()}
    ${smbScanFilterForm()}
    ${query ? smbScanFindings(query) : ''}
    ${smbScanHosts(scan)}
   </div></section>`;
}

function smbScanFilterForm() {
  const severity = ['', 'critical', 'high', 'medium'];
  return `<form id="smb-scan-filters" class="space-top">
   <div class="field-row">
    <div class="field"><label for="smb-scan-filter-text">${smbScanText('Search findings', 'Bulgularda ara')}</label><input id="smb-scan-filter-text" name="text" maxlength="200" value="${attr(smbScanFilters.text)}" placeholder="${attr(smbScanText('path, marker or category', 'yol, işaret veya kategori'))}"></div>
    <div class="field"><label for="smb-scan-filter-host">${smbScanText('Host', 'Sunucu')}</label><input id="smb-scan-filter-host" name="host" maxlength="64" value="${attr(smbScanFilters.host)}"></div>
    <div class="field"><label for="smb-scan-filter-share">${smbScanText('Share', 'Paylaşım')}</label><input id="smb-scan-filter-share" name="share" maxlength="128" value="${attr(smbScanFilters.share)}"></div>
   </div>
   <div class="field-row">
    <div class="field"><label for="smb-scan-filter-severity">${smbScanText('Severity', 'Önem')}</label><select id="smb-scan-filter-severity" name="severity">${severity.map(value => `<option value="${value}" ${smbScanFilters.severity === value ? 'selected' : ''}>${value ? esc(smbScanSeverity(value)) : smbScanText('All severities', 'Tüm önemler')}</option>`).join('')}</select></div>
    <div class="field"><label for="smb-scan-filter-category">${smbScanText('Category', 'Kategori')}</label><select id="smb-scan-filter-category" name="category"><option value="">${smbScanText('All categories', 'Tüm kategoriler')}</option>${(smbScanCategories || []).map(entry => `<option value="${attr(entry.id)}" ${smbScanFilters.category === entry.id ? 'selected' : ''}>${esc(smbScanCategoryLabel(entry.id))}</option>`).join('')}<option value="custom_match" ${smbScanFilters.category === 'custom_match' ? 'selected' : ''}>${esc(smbScanCategoryLabel('custom_match'))}</option></select></div>
    <div class="field"><label for="smb-scan-filter-extension">${smbScanText('Extension', 'Uzantı')}</label><input id="smb-scan-filter-extension" name="extension" maxlength="32" value="${attr(smbScanFilters.extension)}" placeholder="pem, sql"></div>
    <div class="field"><label>&nbsp;</label><button class="button primary" type="submit">${icon('search')}${smbScanText('Apply filters', 'Filtreleri uygula')}</button></div>
   </div>
  </form>`;
}

function smbScanFindings(query) {
  const findings = query.findings || [];
  const total = Number(query.total || 0);
  const limit = Number(query.limit || 50) || 50;
  const offset = Number(query.offset || 0);
  const pages = Math.max(1, Math.ceil(total / limit));
  const pageIndex = Math.floor(offset / limit) + 1;
  const summary = Object.entries(query.by_severity || {}).map(([key, value]) => `<span class="badge ${attr(key)}">${esc(key)} · ${esc(value)}</span>`).join(' ');
  if (!findings.length) {
    return `<div class="space-top"><p>${summary}</p><p class="muted">${smbScanText('No findings match these filters.', 'Bu filtrelerle eşleşen bulgu yok.')}</p></div>`;
  }
  const rows = findings.map(finding => `<tr>
   <td>${smbScanCaseBox({ kind: 'file', host: finding.host, share: finding.share, path: finding.path }, smbScanText('Select finding', 'Bulguyu seç') + ' · ' + finding.path)}</td>
   <td>${badge(finding.severity)}</td>
   <td class="mono">${esc(finding.host)}<br><span class="muted">${esc(finding.share)}</span></td>
   <td class="mono">${esc(finding.path)}</td>
   <td>${esc(smbScanBytes(finding.size))}<br><span class="muted">${finding.modified ? esc(date(finding.modified)) : '—'}</span></td>
   <td>${esc(smbScanCategoryLabel(finding.category))}${finding.markers.length ? '<br><span class="muted">' + finding.markers.map(esc).join(', ') + '</span>' : ''}</td>
   <td>${finding.download ? button('smb-scan-download', smbScanText('Download', 'İndir'), 'download', false, `data-id="${attr(finding.id)}" data-name="${attr(finding.name)}"`) + `<br><span class="muted mono" title="${attr(finding.download.sha256)}">${esc(finding.download.sha256.slice(0, 16))}…</span>` : `<span class="muted">${smbScanText('Not stored', 'Saklanmadı')}</span>`}</td>
  </tr>`);
  const groups = [
    [smbScanText('Categories', 'Kategoriler'), query.by_category, smbScanCategoryLabel],
    [smbScanText('Hosts', 'Sunucular'), query.by_host, value => value],
    [smbScanText('Shares', 'Paylaşımlar'), query.by_share, value => value],
    [smbScanText('Extensions', 'Uzantılar'), query.by_extension, value => value],
  ].map(([label, values, format]) => {
    const entries = Object.entries(values || {}).sort((left, right) => right[1] - left[1]).slice(0, 8);
    // A finding with no extension would otherwise aggregate under an empty key
    // and render as a lone dash followed by a count.
    const name = (key) => esc(format(key) || smbScanText('no extension', 'uzantısız'));
    return entries.length
      ? `<p class="muted">${esc(label)}: ${entries.map(([key, value]) => `<span class="mono">${name(key)}</span> ${esc(value)}`).join(' · ')}</p>`
      : '';
  }).join('');
  return `<div class="space-top"><div class="actions">${summary}<span class="muted">${esc(total)} ${smbScanText('matching findings', 'eşleşen bulgu')}</span></div>${groups}
   ${table([
     smbScanText('Select', 'Seç'),
     smbScanText('Severity', 'Önem'),
     smbScanText('Host / share', 'Sunucu / paylaşım'),
     smbScanText('Path', 'Yol'),
     smbScanText('Size', 'Boyut'),
     smbScanText('Category', 'Kategori'),
     smbScanText('Evidence', 'Kanıt'),
   ], rows, 'record-table smb-findings')}
   ${pages > 1 ? `<div class="panel-footer"><span>${pageIndex} / ${pages}</span><div class="actions">${button('smb-scan-page', smbScanText('Previous', 'Önceki'), 'arrow', false, `data-delta="-1" ${offset === 0 ? 'disabled' : ''}`)}${button('smb-scan-page', smbScanText('Next', 'Sonraki'), 'arrow', false, `data-delta="1" ${offset + limit >= total ? 'disabled' : ''}`)}</div></div>` : ''}
  </div>`;
}

function smbScanHosts(scan) {
  const hosts = scan.hosts || [];
  if (!hosts.length) return '';
  return `<details class="space-top" data-view-key="${attr('smb-scan-hosts:' + scan.id)}"><summary>${smbScanText('Host and share detail', 'Sunucu ve paylaşım ayrıntısı')}</summary>
   ${hosts.map(host => `<section class="space-top">
    <h3 class="mono">${esc(host.host)} ${badge(host.status)}${host.dialect ? ' · <span class="badge outline">SMB ' + esc(host.dialect) + '</span>' : ''}</h3>
    ${host.error ? `<p class="muted">${esc(host.error)}</p>` : ''}
    ${(host.shares || []).map(share => `<details class="space-top" data-view-key="${attr(JSON.stringify(['smb-share', scan.id, host.host, share.name]))}"><summary class="mono">${esc(share.name)} · ${esc(share.files)} ${smbScanText('files', 'dosya')} · ${esc(share.findings.length)} ${smbScanText('findings', 'bulgu')}${(share.access_findings || []).length ? ' · ' + esc(share.access_findings.length) + ' ' + smbScanText('access', 'erişim') : ''}${share.truncated ? ' · ' + smbScanText('limited', 'sınırlı') : ''}</summary>
     <p class="muted">${esc(smbScanStatus(share.status))}${share.share_type ? ' · ' + esc(share.share_type) : ''}${share.status === 'completed' ? ' · ' + (share.readable ? smbScanText('read access', 'okuma erişimi') : smbScanText('no read access advertised', 'okuma erişimi bildirilmedi')) + (share.writable ? ' · ' + smbScanText('write access advertised', 'yazma erişimi bildirildi') : '') : ''}${share.error ? ' · ' + esc(share.error) : ''}</p>
     ${smbScanShareAccess(share, host.host)}
     ${share.findings.slice(0, 100).map(finding => `<div class="status-line">${smbScanCaseBox({ kind: 'file', host: finding.host, share: finding.share, path: finding.path }, smbScanText('Select finding', 'Bulguyu seç') + ' · ' + finding.path)}<span class="badge ${attr(finding.severity)}">${esc(finding.severity)}</span> <span class="mono">${esc(finding.path)}</span> · ${esc(smbScanBytes(finding.size))} · ${esc(smbScanCategoryLabel(finding.category))}</div>`).join('')}
     ${share.findings.length > 100 ? `<p class="muted">${smbScanText('Further findings are available through the filters above.', 'Diğer bulgulara yukarıdaki filtrelerden ulaşabilirsiniz.')}</p>` : ''}
    </details>`).join('')}
   </section>`).join('')}
  </details>`;
}

function smbScanComparisonTable(title, rows) {
  if (!rows || !rows.length) return '';
  return `<h3>${esc(title)} · ${rows.length}</h3>${table(
    [smbScanText('Host', 'Sunucu'), smbScanText('Share', 'Paylaşım'), smbScanText('Path', 'Yol'), smbScanText('Severity', 'Önem')],
    rows.slice(0, 200).map(row => `<tr><td class="mono">${esc(row.host)}</td><td class="mono">${esc(row.share)}</td><td class="mono">${esc(row.path)}</td><td>${badge(row.severity)}</td></tr>`),
    'analysis-record-table'
  )}${rows.length > 200 ? `<p class="muted">${esc(smbScanText('Showing the first 200 differences.', 'İlk 200 fark gösteriliyor.'))}</p>` : ''}`;
}

function smbScanComparisonHtml(result) {
  const total = ['added', 'removed', 'changed', 'added_access', 'removed_access']
    .reduce((sum, key) => sum + (result[key] || []).length, 0);
  const notes = (result.notes || []).map(note => `<li>${esc(note)}</li>`).join('');
  return `<p class="muted">${esc(result.baseline_id)} → ${esc(result.current_id)} · ${total} ${smbScanText('differences', 'fark')}${result.incomplete ? ' · ' + smbScanText('incomplete coverage', 'kapsam eksik') : ''}</p>
   ${notes ? `<div class="notice"><span><ul>${notes}</ul></span></div>` : ''}
   ${total === 0 ? `<p class="muted">${smbScanText('No difference was observed between these scans.', 'Bu taramalar arasında fark gözlenmedi.')}</p>` : ''}
   ${smbScanComparisonTable(smbScanText('New files', 'Yeni dosyalar'), result.added)}
   ${smbScanComparisonTable(smbScanText('File findings no longer observed', 'Yeniden gözlenmeyen dosya bulguları'), result.removed)}
   ${smbScanComparisonTable(smbScanText('Changed files', 'Değişen dosyalar'), result.changed)}
   ${smbScanComparisonTable(smbScanText('New access findings', 'Yeni erişim bulguları'), result.added_access)}
   ${smbScanComparisonTable(smbScanText('Resolved access findings', 'Giderilen erişim bulguları'), result.removed_access)}`;
}

function smbScanShareAccess(share, host = '') {
  const findings = share.access_findings || [];
  const rights = (share.rights || []).map(esc).join(', ') || '—';
  const aces = share.aces || [];
  return `<div class="space-top">
   <p class="muted">${smbScanText('Session rights', 'Oturum hakları')}: <span class="mono">${rights}</span> · ${esc(smbScanAclStatus(share.acl_status))}${share.maximal_access ? ' · <span class="mono">0x' + Number(share.maximal_access).toString(16) + '</span>' : ''}</p>
   ${findings.length ? findings.map(finding => `<div class="status-line">${host ? smbScanCaseBox({ kind: 'access', host, share: share.name, rule: finding.id }, smbScanText('Select finding', 'Bulguyu seç') + ' · ' + finding.title) : ''}<span class="badge ${attr(finding.severity)}">${esc(finding.severity)}</span> <strong>${esc(finding.title)}</strong> <span class="mono muted">${esc(finding.id)}</span><br><span class="muted">${esc(finding.evidence)}</span></div>`).join('') : `<p class="muted">${smbScanText('No share-permission finding for this account or DACL.', 'Bu hesap veya DACL için paylaşım izni bulgusu yok.')}</p>`}
   ${aces.length ? `<details class="space-top" data-view-key="${attr(JSON.stringify(['smb-aces', share.name]))}"><summary>${smbScanText('DACL entries', 'DACL kayıtları')} · ${aces.length}</summary>
    ${table([
      smbScanText('Principal', 'Asıl'),
      smbScanText('SID', 'SID'),
      smbScanText('Effect', 'Etki'),
      smbScanText('Mask', 'Maske'),
      smbScanText('Inherited', 'Devralınan'),
    ], aces.slice(0, 100).map(ace => `<tr>
      <td>${esc(ace.principal || '—')}</td>
      <td class="mono">${esc(ace.sid)}</td>
      <td>${ace.allow ? smbScanText('Allow', 'İzin') : smbScanText('Deny', 'Ret')}</td>
      <td class="mono">0x${Number(ace.mask).toString(16)}</td>
      <td>${ace.inherited ? smbScanText('Yes', 'Evet') : smbScanText('No', 'Hayır')}</td>
    </tr>`), 'analysis-record-table')}
    <p class="muted">${smbScanText('The DACL is share-level only; NTFS permissions and server-side share options may restrict access further.', 'DACL yalnızca paylaşım düzeyindedir; NTFS izinleri ve sunucu tarafı paylaşım seçenekleri erişimi daha da kısıtlayabilir.')}</p>
   </details>` : ''}
  </div>`;
}

function smbScanAllFindings() {
  const scan = smbScanDetail;
  if (!scan || scan.id !== smbScanSelected) return [];
  return (scan.hosts || []).flatMap(host => (host.shares || []).flatMap(share => (share.findings || []).map(finding => ({ ...finding, host: host.host, share: share.name }))));
}

function smbScanCsvCell(value) {
  const text = String(value ?? '');
  return /[",\r\n]/.test(text) ? '"' + text.replaceAll('"', '""') + '"' : text;
}

function smbScanPruneDialog() {
  showDialog(
    dialogHeader(
      smbScanText('Prune stored SMB evidence', 'Saklanan SMB kanıtlarını buda'),
      smbScanText(
        'Remove old scans together with their downloaded evidence. Running scans and the newest scans you keep are never touched.',
        'Eski taramaları indirilen kanıtlarla birlikte silin. Çalışan taramalar ve sakladığınız en yeni taramalar korunur.'
      )
    ) +
      `<form id="smb-scan-prune-form"><div class="dialog-body">
       <div class="field-row">
        <div class="field"><label for="smb-prune-age">${smbScanText('Older than (days)', 'Şundan eski (gün)')}</label><input id="smb-prune-age" name="max_age_days" type="number" min="0" max="3650" value="30"><small>${smbScanText('0 disables the age limit and leaves only the keep count.', '0 yaş sınırını kapatır, yalnızca saklama sayısı uygulanır.')}</small></div>
        <div class="field"><label for="smb-prune-keep">${smbScanText('Always keep newest', 'Her zaman saklanacak en yeni')}</label><input id="smb-prune-keep" name="keep" type="number" min="0" max="1000" value="5"></div>
       </div>
       <p class="muted">${smbScanText('Prune first lists what would be removed; nothing is deleted until you confirm.', 'Buda işlemi önce nelerin silineceğini listeler; onaylayana kadar hiçbir şey silinmez.')}</p>
       <div id="smb-prune-preview" aria-live="polite"></div>
      </div><div class="dialog-footer">
        <button class="button" type="button" data-action="close">${smbScanText('Cancel', 'Vazgeç')}</button>
        <button class="button primary" type="submit">${smbScanText('Preview removal', 'Silinecekleri önizle')}</button>
      </div></form>`
  );
}

/// Resume needs the secret again because it is never stored with the scan.
function smbScanResumeDialog(id, rerun = false) {
  const scan = smbScanList.find(entry => entry.id === id);
  if (!scan) return;
  // The backend reports how many targets have no recorded result; a failed or
  // cancelled run that already covered every target is not resumable.
  const recordedLeft = Number(scan.targets || 0) - Number(scan.totals?.hosts || 0);
  const remaining = Math.max(0, Number(scan.remaining_targets ?? recordedLeft));
  const secretField =
    scan.auth === 'password'
      ? `<div class="field"><label for="smb-resume-password">${smbScanText('Password', 'Parola')}</label><input id="smb-resume-password" name="password" type="password" autocomplete="new-password" maxlength="4096" required></div>`
      : scan.auth === 'hash'
        ? `<div class="field"><label for="smb-resume-hash">${smbScanText('NT hash', 'NT hash')}</label><input id="smb-resume-hash" name="nt_hash" autocomplete="off" maxlength="65" spellcheck="false" placeholder="NTHASH or LMHASH:NTHASH" required></div>`
        : scan.auth === 'kerberos'
          ? `<p class="muted">${smbScanText('The Kerberos ticket cache is read again; it must still belong to the stored account.', 'Kerberos bilet önbelleği yeniden okunur; kayıtlı hesaba ait olmalıdır.')}</p>`
          : '';
  showDialog(
    dialogHeader(
      rerun?smbScanText('Run SMB scan again','SMB taramasını yeniden çalıştır'):smbScanText('Resume SMB scan', 'SMB taramasını sürdür'),
      rerun?smbScanText('Start a new run with the saved settings and enter the account secret again.','Kayıtlı ayarlarla yeni bir tarama başlatmak için hesap parolasını yeniden girin.'):smbScanText(
        'Only targets without a recorded result are visited again. Scope, filters, limits and the account are taken from the stored scan; credentials are never stored, so they must be supplied again.',
        'Yalnızca sonucu kayıtlı olmayan hedefler yeniden ziyaret edilir. Kapsam, filtreler, limitler ve hesap kayıtlı taramadan alınır; kimlik bilgileri saklanmadığı için yeniden girilmelidir.'
      )
    ) +
      `<form id="smb-scan-resume-form"><div class="dialog-body">
       <dl class="web-scan-facts">
        <div><dt>${smbScanText('Scan', 'Tarama')}</dt><dd>${esc(scan.name)}</dd></div>
        <div><dt>${smbScanText('Account', 'Hesap')}</dt><dd class="mono">${esc(scan.auth)} · ${esc(scan.username || 'guest')}</dd></div>
        <div><dt>${smbScanText('Targets left', 'Kalan hedef')}</dt><dd>${esc(remaining)} / ${esc(Number(scan.targets || 0))}</dd></div>
       </dl>
       ${secretField}
       <p class="error-inline" id="smb-resume-status" role="alert" aria-live="polite"></p>
      </div><div class="dialog-footer">
        <button class="button" type="button" data-action="close">${smbScanText('Cancel', 'Vazgeç')}</button>
        <button class="button primary" type="button" data-action="smb-scan-resume-confirm" data-rerun="${rerun?'1':'0'}" data-id="${attr(scan.id)}">${icon('scan-start')}${rerun?smbScanText('Run again','Yeniden tara'):smbScanText('Resume scan', 'Taramayı sürdür')}</button>
      </div></form>`
  );
}

function smbScanCompareDialog() {
  const finished = smbScanList.filter(scan => !['queued', 'running', 'cancelling'].includes(scan.status));
  const optionsFor = (selected) => finished
    .map(scan => `<option value="${attr(scan.id)}" ${scan.id === selected ? 'selected' : ''}>${esc(scan.name)} · ${esc(scan.id)}</option>`)
    .join('');
  if (finished.length < 2) {
    toast(smbScanText('Two finished scans are required.', 'İki tamamlanmış tarama gerekir.'));
    return;
  }
  // Default to the open scan as the current run and the newest other scan as
  // the baseline, so the first submit cannot compare a scan with itself.
  const current = finished.some(scan => scan.id === smbScanSelected)
    ? smbScanSelected
    : finished[0].id;
  const baseline = (finished.find(scan => scan.id !== current) || finished[0]).id;
  const options = optionsFor(baseline);
  const currentOptions = optionsFor(current);
  showDialog(
    dialogHeader(
      smbScanText('Compare SMB scans', 'SMB taramalarını karşılaştır'),
      smbScanText(
        'Compare findings by host, share and path. Previously observed findings are shown only when the scan settings and recorded coverage allow a comparison.',
        'Bulguları sunucu, paylaşım ve yol bazında karşılaştırın. Önceki bulgular, tarama ayarları ve kaydedilen kapsam karşılaştırmaya izin verdiğinde gösterilir.'
      )
    ) +
      `<form id="smb-scan-compare-form"><div class="dialog-body">
       <div class="field"><label for="smb-compare-baseline">${smbScanText('Baseline scan', 'Temel tarama')}</label><select id="smb-compare-baseline" name="baseline_id">${options}</select></div>
       <div class="field"><label for="smb-compare-current">${smbScanText('Current scan', 'Güncel tarama')}</label><select id="smb-compare-current" name="current_id">${currentOptions}</select></div>
       <div id="smb-compare-result" aria-live="polite"></div>
      </div><div class="dialog-footer">
        <button class="button" type="button" data-action="close">${smbScanText('Close', 'Kapat')}</button>
        <button class="button primary" type="submit">${smbScanText('Compare', 'Karşılaştır')}</button>
      </div></form>`
  );
}

async function smbScanReportPdf(id) {
  if (!id) return;
  const workspaceId = currentWorkspaceId();
  const query = '?id=' + encodeURIComponent(id) + (workspaceId ? '&workspace=' + encodeURIComponent(workspaceId) : '');
  try {
    const response = await fetch(
      '/api/smb-scan/report.pdf' + query,
      { headers: { 'X-Cumo-Token': token }, signal: AbortSignal.timeout(180000) }
    );
    if (!response.ok) {
      throw new Error((await response.text()).slice(0, 200) || smbScanText('PDF report failed', 'PDF raporu oluşturulamadı'));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'cumo-smb-report-' + id + '.pdf';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    toast(error.message);
  }
}

async function smbScanDownload(findingId, name) {
  if (!findingId || !smbScanSelected) return;
  const workspaceId = currentWorkspaceId();
  const query = workspaceId ? '?workspace=' + encodeURIComponent(workspaceId) : '';
  try {
    const response = await fetch(
      '/smb-files/' + encodeURIComponent(smbScanSelected) + '/' + encodeURIComponent(findingId) + query,
      { headers: { 'X-Cumo-Token': token }, signal: AbortSignal.timeout(120000) }
    );
    if (!response.ok) {
      throw new Error((await response.text()).slice(0, 200) || smbScanText('Evidence download failed', 'Kanıt indirilemedi'));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = name || 'smb-evidence';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    toast(error.message);
  }
}

function smbScanScheduleDialog(scan) {
  if (!['guest', 'kerberos'].includes(scan.auth)) {
    toast(smbScanText(
      'Only guest and Kerberos scans can be scheduled because password and NT hash secrets are never stored.',
      'Yalnızca guest ve Kerberos taramaları zamanlanabilir; parola ve NT hash sırları hiçbir zaman saklanmaz.'
    ));
    return;
  }
  showDialog(
    dialogHeader(
      smbScanText('Schedule SMB scan', 'SMB taramasını zamanla'),
      smbScanText(
        'A recurring monitor starts a new scan from this configuration and compares it with the previous completed scan.',
        'Tekrarlanan izleme bu yapılandırmadan yeni bir tarama başlatır ve önceki tamamlanmış taramayla karşılaştırır.'
      )
    ) +
      `<form id="smb-scan-schedule-form" data-id="${attr(scan.id)}"><div class="dialog-body">
       <p class="muted">${smbScanText('Template', 'Şablon')}: <span class="mono" data-no-translate>${esc(scan.id)}</span></p>
       <div class="field"><label for="smb-schedule-name">${smbScanText('Name', 'Ad')}</label><input id="smb-schedule-name" name="name" maxlength="120" required value="${attr(scan.name + ' · recurring')}"></div>
       <div class="field"><label for="smb-schedule-interval">${smbScanText('Interval (minutes)', 'Aralık (dakika)')}</label><input id="smb-schedule-interval" name="interval_minutes" type="number" min="15" max="525600" value="10080" required></div>
       <div class="field-row">
        <div class="field"><label for="smb-schedule-window-start">${smbScanText('UTC window start hour', 'UTC başlangıç saati')}</label><input id="smb-schedule-window-start" name="window_start" type="number" min="0" max="23" value="0" required></div>
        <div class="field"><label for="smb-schedule-window-end">${smbScanText('UTC window end hour', 'UTC bitiş saati')}</label><input id="smb-schedule-window-end" name="window_end" type="number" min="0" max="23" value="0" required></div>
       </div>
       <label class="checkbox-label"><input type="checkbox" name="enabled" checked>${smbScanText('Enable recurring scans', 'Tekrarlanan taramaları etkinleştir')}</label>
       <p class="muted">${smbScanText('The first run compares against this scan. Later runs compare against the previous completed run. Only new file findings and new access findings open Operations cases; removed files and resolved access findings are reported but never close cases automatically.', 'İlk çalışma bu taramayla karşılaştırır. Sonraki çalışmalar önceki tamamlanmış taramayla karşılaştırır. Yalnızca yeni dosya bulguları ve yeni erişim bulguları Operations vakası açar; kaldırılan dosyalar ve çözülen erişim bulguları raporlanır ancak vakaları otomatik kapatmaz.')}</p>
       <p id="smb-schedule-status" class="error-inline" role="alert"></p>
      </div><div class="dialog-footer">
        <button class="button" type="button" data-action="close">${smbScanText('Cancel', 'İptal')}</button>
        <button class="button primary" type="submit">${smbScanText('Create monitor', 'İzleme oluştur')}</button>
      </div></form>`
  );
}

function smbScanAction(element) {
  const action = element.dataset.action;
  if(action==='smb-scan-task-rerun'){smbScanResumeDialog(element.dataset.id,true);return true;}
  if(action==='smb-scan-task-open'){
    smbScanSelected=element.dataset.id;smbScanDetail=null;smbScanQuery=null;smbScanOffset=0;smbScanLast=0;
    location.hash='smb-scan';return true;
  }
  if (action === 'smb-scan-refresh') {
    smbScanRefresh(true);
    return true;
  }
  if (action === 'smb-scan-open') {
    smbScanSelected = element.dataset.id || '';
    smbScanOffset = 0;
    smbScanDetail = null;
    smbScanQuery = null;
    smbScanRefresh(true);
    return true;
  }
  if (action === 'smb-scan-close') {
    smbScanSelected = '';
    smbScanDetail = null;
    smbScanQuery = null;
    render();
    return true;
  }
  if (action === 'smb-scan-cancel') {
    const id = element.dataset.id;
    if (!id) return true;
    api('/api/smb-scan/cancel', { id })
      .then(() => {
        toast(smbScanText('SMB scan cancellation requested', 'SMB taraması için iptal istendi'));
        smbScanRefresh(true);
      })
      .catch(error => toast(error.message));
    return true;
  }
  if (action === 'smb-scan-delete') {
    const id = element.dataset.id;
    const scan = smbScanList.find(entry => entry.id === id);
    if (!id || !scan) return true;
    showDialog(
      dialogHeader(
        smbScanText('Delete SMB scan', 'SMB taramasını sil'),
        smbScanText(
          'The stored report and every downloaded evidence file are removed. This cannot be undone.',
          'Saklanan rapor ve indirilen tüm kanıt dosyaları silinir. Bu işlem geri alınamaz.'
        )
      ) +
        `<div class="dialog-body"><dl class="web-scan-facts">
         <div><dt>${smbScanText('Scan', 'Tarama')}</dt><dd>${esc(scan.name)}</dd></div>
         <div><dt>${smbScanText('Identifiers', 'Kimlik')}</dt><dd class="mono">${esc(scan.id)}</dd></div>
         <div><dt>${smbScanText('Stored evidence', 'Saklanan kanıt')}</dt><dd>${esc(Number(scan.totals?.downloaded || 0))} · ${smbScanBytes(scan.totals?.downloaded_bytes)}</dd></div>
        </dl></div><div class="dialog-footer">
         <button class="button" type="button" data-action="close">${smbScanText('Cancel', 'Vazgeç')}</button>
         <button class="button primary" type="button" data-action="smb-scan-delete-confirm" data-id="${attr(scan.id)}">${icon('trash')}${smbScanText('Delete scan', 'Taramayı sil')}</button>
        </div>`
    );
    return true;
  }
  if (action === 'smb-scan-delete-confirm') {
    const id = element.dataset.id;
    if (!id) return true;
    element.disabled = true;
    api('/api/smb-scan/delete', { id })
      .then(() => {
        if (smbScanSelected === id) {
          smbScanSelected = '';
          smbScanDetail = null;
          smbScanQuery = null;
        }
        dialog.close();
        toast(smbScanText('SMB scan deleted', 'SMB taraması silindi'));
        smbScanRefresh(true);
      })
      .catch(error => toast(error.message))
      .finally(() => {
        if (element.isConnected) element.disabled = false;
      });
    return true;
  }
  if (action === 'smb-scan-page') {
    smbScanOffset = Math.max(0, smbScanOffset + Number(element.dataset.delta || 0) * 50);
    smbScanRefresh(true);
    return true;
  }
  if (action === 'smb-scan-prune-open') {
    smbScanPruneDialog();
    return true;
  }
  if (action === 'smb-scan-categories-retry') {
    smbScanCategoryError = '';
    smbScanCategories = null;
    smbScanLast = 0;
    smbScanRefresh(true).then(() => smbScanRender(true));
    return true;
  }
  if (action === 'smb-scan-preset') {
    const preset = smbScanPresets.find(entry => entry.id === element.dataset.preset);
    if (!preset || !smbScanCategories) return true;
    const groups = preset.groups;
    for (const box of document.querySelectorAll('#smb-scan-categories input[name=category]')) {
      const group = box.dataset.group;
      box.checked = groups === null || groups.includes(group);
    }
    smbScanSyncCategories();
    return true;
  }
  if (action === 'smb-scan-group-toggle') {
    const group = element.dataset.group;
    const boxes = Array.from(document.querySelectorAll('#smb-scan-categories input[name=category]')).filter(box => box.dataset.group === group);
    const enable = boxes.some(box => !box.checked);
    for (const box of boxes) box.checked = enable;
    smbScanSyncCategories();
    return true;
  }
  if (action === 'smb-scan-categories-all' || action === 'smb-scan-categories-none') {
    const selectAll = action === 'smb-scan-categories-all';
    for (const box of document.querySelectorAll('#smb-scan-categories input[name=category]')) box.checked = selectAll;
    smbScanSyncCategories();
    return true;
  }
  if (action === 'smb-scan-report') {
    const id = smbScanSelected;
    if (!id) return true;
    api('/api/smb-scan/report.html?id=' + encodeURIComponent(id))
      .then(result => download('cumo-smb-report-' + id + '.html', 'text/html;charset=utf-8', result.document || ''))
      .catch(error => toast(error.message));
    return true;
  }
  if (action === 'smb-scan-sarif') {
    const id = smbScanSelected;
    if (!id) return true;
    api('/api/smb-scan/report.sarif?id=' + encodeURIComponent(id))
      .then(result => download('cumo-smb-report-' + id + '.sarif', 'application/json', JSON.stringify(result, null, 2)))
      .catch(error => toast(error.message));
    return true;
  }
  if (action === 'smb-scan-pdf') {
    smbScanReportPdf(smbScanSelected);
    return true;
  }
  if (action === 'smb-scan-compare') {
    smbScanCompareDialog();
    return true;
  }
  if (action === 'smb-scan-schedule') {
    const scan = smbScanDetail && smbScanDetail.id === smbScanSelected
      ? smbScanDetail
      : smbScanList.find(entry => entry.id === smbScanSelected);
    if (scan) smbScanScheduleDialog(scan);
    return true;
  }
  if (action === 'smb-scan-resume') {
    smbScanResumeDialog(element.dataset.id);
    return true;
  }
  if (action === 'smb-scan-resume-confirm') {
    const id = element.dataset.id;
    const form = document.getElementById('smb-scan-resume-form');
    if (!id || !form) return true;
    element.disabled = true;
    const request = { id, retry_recorded: false };
    if (form.elements.nt_hash) request.nt_hash = form.elements.nt_hash.value.trim();
    if (form.elements.password) request.password = form.elements.password.value;
    const rerun=element.dataset.rerun==='1';
    api(rerun?'/api/smb-scan/rerun':'/api/smb-scan/resume', request)
      .then(result => {
        dialog.close();
        smbScanSelected = result.id||id;
        smbScanOffset = 0;
        smbScanDetail = null;
        smbScanQuery = null;
        if(rerun)toast(smbScanText('New SMB scan started','Yeni SMB taraması başladı'));
        else toast(
          smbScanText(
            `Resumed: ${result.remaining} target(s) left`,
            `Sürdürüldü: ${result.remaining} hedef kaldı`
          )
        );
        return smbScanRefresh(true);
      })
      .catch(error => {
        const status = form.querySelector('#smb-resume-status');
        if (status) status.textContent = error.message;
        else toast(error.message);
      })
      .finally(() => {
        if (element.isConnected) element.disabled = false;
      });
    return true;
  }
  if (action === 'smb-scan-download') {
    smbScanDownload(element.dataset.id, element.dataset.name);
    return true;
  }
  if (action === 'smb-scan-cases') {
    smbScanOpenCases(element);
    return true;
  }
  if (action === 'smb-scan-json') {
    const scan = smbScanDetail;
    if (scan) download('cumo-smb-scan-' + scan.id + '.json', 'application/json', JSON.stringify(scan, null, 2));
    return true;
  }
  if (action === 'smb-scan-csv') {
    const scan = smbScanDetail;
    if (!scan) return true;
    const fields = ['Host', 'Share', 'Path', 'Size', 'Severity', 'Category', 'Markers', 'Downloaded', 'SHA-256'];
    const rows = smbScanAllFindings().map(finding => [
      finding.host,
      finding.share,
      finding.path,
      finding.size,
      finding.severity,
      finding.category,
      (finding.markers || []).join(' '),
      finding.download ? 'yes' : 'no',
      finding.download ? finding.download.sha256 : '',
    ]);
    const accessFields = ['Host', 'Share', 'Severity', 'Finding', 'Evidence'];
    const accessRows = (scan.hosts || []).flatMap(host => (host.shares || []).flatMap(share => (share.access_findings || []).map(finding => [host.host, share.name, finding.severity, finding.title, finding.evidence])));
    download('cumo-smb-scan-' + scan.id + '.csv', 'text/csv;charset=utf-8', [fields, ...rows, [], accessFields, ...accessRows].map(row => row.map(smbScanCsvCell).join(',')).join('\r\n'));
    return true;
  }
  return false;
}

function smbScanToggleAuth(form) {
  const selected = form.elements.auth.value;
  for (const field of form.querySelectorAll('[data-smb-auth]')) {
    field.hidden = !field.dataset.smbAuth.split(/\s+/).includes(selected);
  }
}

function splitTerms(value) {
  return String(value || '')
    .split(/[\r\n,]+/)
    .map(term => term.trim())
    .filter(Boolean);
}

function smbScanSyncCategories() {
  const boxes = Array.from(document.querySelectorAll('#smb-scan-categories input[name=category]'));
  if (!boxes.length) return;
  smbScanCategorySelection = new Set(boxes.filter(box => box.checked).map(box => box.value));
  const count = document.getElementById('smb-scan-category-count');
  if (count) count.textContent = smbScanCategorySummary();
}

document.addEventListener('change', event => {
  if (event.target?.dataset?.smbCase) {
    smbScanSyncCaseSelection(event.target);
    return;
  }
  if (event.target?.id === 'smb-scan-auth') {
    const form = event.target.closest('#smb-scan-form');
    if (form) smbScanToggleAuth(form);
    return;
  }
  if (event.target?.name === 'category' && event.target.closest('#smb-scan-categories')) {
    smbScanSyncCategories();
  }
});

document.addEventListener('submit', async event => {
  const form = event.target;
  if (form.id === 'smb-scan-schedule-form') {
    event.preventDefault();
    const submit = form.querySelector('[type=submit]');
    submit.disabled = true;
    const status = form.querySelector('#smb-schedule-status');
    try {
      await api('/api/operations/monitor', {
        name: form.elements.name.value.trim(),
        source: 'smb',
        source_task: '',
        smb_scan_id: form.dataset.id,
        smb_compare_to: 'previous',
        enabled: form.elements.enabled.checked,
        interval_seconds: Number(form.elements.interval_minutes.value) * 60,
        window_start: Number(form.elements.window_start.value),
        window_end: Number(form.elements.window_end.value),
        next_run: 0,
      });
      dialog.close();
      toast(smbScanText('Recurring SMB scan monitor created.', 'Tekrarlanan SMB tarama izlemesi oluşturuldu.'));
    } catch (error) {
      if (status) status.textContent = error.message;
      else toast(error.message);
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
    return;
  }
  if (form.id === 'smb-scan-compare-form') {
    event.preventDefault();
    const output = form.querySelector('#smb-compare-result');
    const submit = form.querySelector('[type=submit]');
    submit.disabled = true;
    try {
      const result = await api('/api/smb-scan/compare', {
        baseline_id: form.elements.baseline_id.value,
        current_id: form.elements.current_id.value,
      });
      output.innerHTML = smbScanComparisonHtml(result);
    } catch (error) {
      output.innerHTML = `<p class="error-inline">${esc(error.message)}</p>`;
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
    return;
  }
  if (form.id === 'smb-scan-prune-form') {
    event.preventDefault();
    const output = form.querySelector('#smb-prune-preview');
    const submit = form.querySelector('[type=submit]');
    const maxAge = Math.max(0, Math.min(3650, Number(form.elements.max_age_days.value || 0)));
    const keep = Math.max(0, Math.min(1000, Number(form.elements.keep.value || 0)));
    const confirmStep = submit.dataset.stage === 'confirm';
    submit.disabled = true;
    try {
      const result = await api('/api/smb-scan/prune', {
        max_age_days: maxAge,
        keep,
        dry_run: !confirmStep,
      });
      if (!confirmStep) {
        const removed = result.removed || [];
        output.innerHTML = removed.length
          ? `<p>${esc(smbScanText('These scans would be removed:', 'Şu taramalar silinecek:'))}</p><ul>${removed.map(id => `<li class="mono">${esc(id)}</li>`).join('')}</ul><p class="muted">${esc(smbScanBytes(result.bytes))}</p>`
          : `<p class="muted">${esc(smbScanText('No stored scan matches this retention window.', 'Bu saklama penceresiyle eşleşen tarama yok.'))}</p>`;
        if (removed.length) {
          submit.dataset.stage = 'confirm';
          submit.textContent = smbScanText('Delete these scans', 'Bu taramaları sil');
        }
      } else {
        delete submit.dataset.stage;
        dialog.close();
        toast(smbScanText('Old SMB evidence removed', 'Eski SMB kanıtları silindi'));
        smbScanSelected = '';
        smbScanDetail = null;
        smbScanQuery = null;
        await smbScanRefresh(true);
      }
    } catch (error) {
      output.innerHTML = `<p class="error-inline">${esc(error.message)}</p>`;
    } finally {
      if (submit.isConnected) submit.disabled = false;
    }
    return;
  }
  if (form.id === 'smb-scan-filters') {
    event.preventDefault();
    smbScanFilters = {
      text: form.elements.text.value.trim(),
      host: form.elements.host.value.trim(),
      share: form.elements.share.value.trim(),
      severity: form.elements.severity.value,
      category: form.elements.category.value,
      extension: form.elements.extension.value.trim(),
    };
    smbScanOffset = 0;
    smbScanRefresh(true);
    return;
  }
  if (form.id !== 'smb-scan-form') return;
  event.preventDefault();
  if (smbScanBusy) return;
  const workspace = currentWorkspaceId();
  const submit = form.querySelector('[type=submit]');
  const status = form.querySelector('#smb-scan-status');
  const fileBytes = Math.max(1, Math.min(32, Number(form.elements.max_file_mib.value || 8))) * 1024 * 1024;
  const totalBytes = Math.max(1, Math.min(512, Number(form.elements.max_total_mib.value || 128))) * 1024 * 1024;
  const request = {
    name: form.elements.name.value.trim(),
    targets: form.elements.targets.value,
    auth: form.elements.auth.value,
    username: form.elements.username.value.trim(),
    password: form.elements.password.value,
    domain: form.elements.domain.value.trim(),
    nt_hash: form.elements.nt_hash.value.trim(),
    download: form.elements.download.checked,
    max_depth: Number(form.elements.max_depth.value || 3),
    include_admin_shares: form.elements.include_admin_shares.checked,
    review_acl: form.elements.review_acl.checked,
    shares: form.elements.shares.value.trim(),
    max_file_bytes: fileBytes,
    max_total_bytes: totalBytes,
    categories: Array.from(form.querySelectorAll('#smb-scan-categories input[name=category]:checked')).map(box => box.value),
    custom_keywords: splitTerms(form.elements.custom_keywords.value),
    custom_extensions: splitTerms(form.elements.custom_extensions.value),
    custom_content: form.elements.custom_content.checked,
    exclude_keywords: splitTerms(form.elements.exclude_keywords.value),
    exclude_extensions: splitTerms(form.elements.exclude_extensions.value),
    min_severity: form.elements.min_severity.value,
    download_policy: form.elements.download_policy.value,
    authorized: form.elements.authorized.checked,
  };
  if (!request.categories.length && !request.custom_keywords.length && !request.custom_extensions.length) {
    status.textContent = smbScanText(
      'Select at least one category or enter a custom keyword or extension.',
      'En az bir kategori seçin veya özel bir kelime ya da uzantı girin.'
    );
    smbScanBusy = false;
    submit.disabled = false;
    return;
  }
  smbScanBusy = true;
  submit.disabled = true;
  status.textContent = smbScanText('Starting SMB scan…', 'SMB taraması başlatılıyor…');
  try {
    const result = await api('/api/smb-scan/start', request);
    if (workspace !== currentWorkspaceId()) return;
    form.elements.password.value = '';
    form.elements.nt_hash.value = '';
    smbScanSelected = result.id;
    smbScanOffset = 0;
    smbScanDetail = null;
    smbScanQuery = null;
    status.textContent = smbScanText('SMB scan queued.', 'SMB taraması sıraya alındı.');
    toast(smbScanText('SMB scan started', 'SMB taraması başladı'));
    await smbScanRefresh(true);
  } catch (error) {
    status.textContent = error.message;
  } finally {
    smbScanBusy = false;
    submit.disabled = false;
  }
});

function smbScanLifecycle() {
  if (page !== 'smb-scan') return;
  const form = document.getElementById('smb-scan-form');
  if (form) smbScanToggleAuth(form);
}
