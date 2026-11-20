// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Capability launcher shared by the Scan tasks page. Every scan type Cumo can
// start is listed here: network discovery, web assessment, the standalone SMB
// share scanner and the read-only Active Directory assessment. Each card opens
// a compact start form; the richer launchers stay available on their own pages.

function scanLauncherText(en, tr) {
  return state.settings.language === 'tr' ? tr : en;
}

const SCAN_CAPABILITIES = [
  {
    id: 'network',
    icon: 'cumo-tasks',
    label: ['Network scan', 'Ağ taraması'],
    detail: [
      'TCP/UDP discovery, service identity and optional vulnerability assessment.',
      'TCP/UDP keşfi, servis kimliği ve isteğe bağlı zafiyet değerlendirmesi.',
    ],
    action: 'new-scan',
    start: ['Open wizard', 'Sihirbazı aç'],
  },
  {
    id: 'web',
    icon: 'cumo-web-scan',
    label: ['Web scan', 'Web taraması'],
    detail: [
      'Dedicated web assessment with crawl, check families and bounded HTTP evidence.',
      'Gezinme, kontrol aileleri ve sınırlı HTTP kanıtıyla ayrı web değerlendirmesi.',
    ],
    action: 'tasks-scan-web',
    start: ['Start web scan', 'Web taramasını başlat'],
  },
  {
    id: 'smb',
    icon: 'cumo-smb-scan',
    label: ['SMB scan', 'SMB taraması'],
    detail: [
      'Guest, password or NT hash share analysis with local evidence downloads.',
      'Guest, parola veya NT hash ile paylaşım analizi ve yerel kanıt indirme.',
    ],
    action: 'tasks-scan-smb',
    start: ['Start SMB scan', 'SMB taramasını başlat'],
  },
  {
    id: 'active-directory',
    icon: 'cumo-active-directory',
    label: ['Active Directory scan', 'Active Directory taraması'],
    detail: [
      'Read-only domain controller assessment; credentials are optional.',
      'Salt okunur etki alanı denetleyicisi değerlendirmesi; kimlik bilgileri isteğe bağlıdır.',
    ],
    action: 'tasks-scan-ad',
    start: ['Start AD assessment', 'AD denetimini başlat'],
  },
];

function scanCapabilityPanel() {
  const cards = SCAN_CAPABILITIES.map(capability => `<button type="button" class="stat stat-link scan-capability" data-action="${capability.action}">
    <span class="stat-top">${icon(capability.icon)}${esc(scanLauncherText(capability.label[0], capability.label[1]))}</span>
    <small>${esc(scanLauncherText(capability.detail[0], capability.detail[1]))}</small>
    <strong>${esc(scanLauncherText(capability.start[0], capability.start[1]))} ${icon('arrow')}</strong>
  </button>`).join('');
  return `<section class="panel space-top"><div class="panel-header"><h2>${scanLauncherText('Start a scan', 'Tarama başlat')}</h2><span class="badge outline">${SCAN_CAPABILITIES.length} ${scanLauncherText('capabilities', 'yetenek')}</span></div>
   <div class="panel-body"><p class="muted">${scanLauncherText(
     'Every scan type can be started here. Scope, credentials and policy stay visible; dedicated pages keep the full configuration.',
     'Her tarama türü buradan başlatılabilir. Kapsam, kimlik bilgileri ve ilke görünür kalır; tam yapılandırma kendi sayfalarındadır.'
   )}</p><div class="stats scan-capabilities">${cards}</div></div></section>`;
}

function scanLauncherOptionList(values) {
  return values.map(([value, label]) => `<option value="${attr(value)}">${esc(label)}</option>`).join('');
}

function scanLauncherWebDialog() {
  const profiles = typeof WEB_SCAN_PROFILES !== 'undefined' ? WEB_SCAN_PROFILES : [['full', 'Full']];
  showDialog(
    dialogHeader(
      scanLauncherText('Start a web scan', 'Web taraması başlat'),
      scanLauncherText(
        'The web scan launcher starts a dedicated assessment task. Profile policy and family selection stay visible; open the Web scan page for the full launcher.',
        'Web tarama başlatıcısı ayrı bir değerlendirme görevi oluşturur. Profil ilkesi ve aile seçimi görünür kalır; tam başlatıcı için Web scan sayfasını açın.'
      )
    ) +
      `<form id="tasks-web-scan-form"><div class="dialog-body">
       <div class="field"><label for="tasks-web-targets">${scanLauncherText('Targets · one per line', 'Hedefler · her satıra bir tane')}</label><textarea id="tasks-web-targets" name="targets" rows="3" required spellcheck="false" placeholder="https://example.com&#10;192.0.2.10"></textarea><small>${scanLauncherText('IPv4/IPv6 addresses, domain names and HTTP(S) URLs. Up to 1,000 targets.', 'IPv4/IPv6 adresleri, alan adları ve HTTP(S) URL’leri. En fazla 1.000 hedef.')}</small></div>
       <div class="field-row">
        <div class="field"><label for="tasks-web-profile">${scanLauncherText('Scan profile', 'Tarama profili')}</label><select id="tasks-web-profile" name="profile">${scanLauncherOptionList(profiles.map(([value, label]) => [value, tr(label)]))}</select></div>
        <div class="field"><label for="tasks-web-name">${scanLauncherText('Scan name (optional)', 'Tarama adı (isteğe bağlı)')}</label><input id="tasks-web-name" name="name" maxlength="120" autocomplete="off"></div>
       </div>
       <label class="checkbox-label"><input type="checkbox" name="nuclei">${scanLauncherText('Add Nuclei template matching', 'Nuclei şablon eşleştirmesini ekle')}</label>
       <p class="error-inline" id="tasks-web-status" role="alert" aria-live="polite"></p>
      </div><div class="dialog-footer"><button class="button" type="button" data-action="close">${scanLauncherText('Cancel', 'Vazgeç')}</button><button class="button primary" type="submit">${icon('play')}${scanLauncherText('Start web scan', 'Web taramasını başlat')}</button></div></form>`
  );
}

function scanLauncherSmbDialog() {
  showDialog(
    dialogHeader(
      scanLauncherText('Start an SMB scan', 'SMB taraması başlat'),
      scanLauncherText(
        'Guest, password or NT hash. Every sensitive-file category is selected by default; adjust the selection on the SMB scan page.',
        'Guest, parola veya NT hash. Tüm hassas dosya kategorileri varsayılan olarak seçilidir; seçimi SMB scan sayfasında değiştirin.'
      )
    ) +
      `<form id="tasks-smb-scan-form"><div class="dialog-body">
       <div class="field"><label for="tasks-smb-targets">${scanLauncherText('Targets', 'Hedefler')}</label><textarea id="tasks-smb-targets" name="targets" rows="3" required spellcheck="false" placeholder="192.168.1.10&#10;192.168.1.0/24"></textarea><small>${scanLauncherText('Up to 4,096 addresses. Port 445 must be reachable.', 'En fazla 4.096 adres. 445 portuna erişilebilir olmalıdır.')}</small></div>
       <div class="field-row">
        <div class="field"><label for="tasks-smb-auth">${scanLauncherText('Authentication', 'Kimlik doğrulama')}</label><select id="tasks-smb-auth" name="auth">
         <option value="guest">${scanLauncherText('Guest (empty password)', 'Guest (boş parola)')}</option>
         <option value="password">${scanLauncherText('Username and password', 'Kullanıcı adı ve parola')}</option>
         <option value="hash">${scanLauncherText('Pass the hash (NT hash)', 'Pass the hash (NT hash)')}</option>
        </select></div>
        <div class="field" data-tasks-smb-auth="password hash"><label for="tasks-smb-user">${scanLauncherText('Username', 'Kullanıcı adı')}</label><input id="tasks-smb-user" name="username" autocomplete="off" maxlength="256" spellcheck="false"></div>
       </div>
       <div class="field-row">
        <div class="field" data-tasks-smb-auth="password"><label for="tasks-smb-password">${scanLauncherText('Password', 'Parola')}</label><input id="tasks-smb-password" name="password" type="password" autocomplete="new-password" maxlength="4096"></div>
        <div class="field" data-tasks-smb-auth="hash"><label for="tasks-smb-hash">${scanLauncherText('NT hash', 'NT hash')}</label><input id="tasks-smb-hash" name="nt_hash" autocomplete="off" maxlength="65" spellcheck="false" placeholder="NTHASH or LMHASH:NTHASH"></div>
        <div class="field"><label for="tasks-smb-domain">${scanLauncherText('Domain', 'Domain')}</label><input id="tasks-smb-domain" name="domain" maxlength="256" spellcheck="false" placeholder="WORKGROUP"></div>
       </div>
       <div class="field-row">
        <div class="field"><label for="tasks-smb-depth">${scanLauncherText('Maximum directory depth', 'En fazla dizin derinliği')}</label><input id="tasks-smb-depth" name="max_depth" type="number" min="0" max="8" value="3"></div>
        <div class="field"><label for="tasks-smb-name">${scanLauncherText('Scan name (optional)', 'Tarama adı (isteğe bağlı)')}</label><input id="tasks-smb-name" name="name" maxlength="120"></div>
       </div>
       <label class="checkbox-label"><input type="checkbox" name="download" checked>${scanLauncherText('Download matched sensitive files locally', 'Eşleşen hassas dosyaları yerel olarak indir')}</label>
       <label class="checkbox-label"><input type="checkbox" name="include_admin_shares">${scanLauncherText('Include administrative shares', 'Yönetici paylaşımlarını dahil et')}</label>
       <label class="checkbox-label"><input type="checkbox" name="authorized" required>${scanLauncherText('I am authorized to assess these SMB targets.', 'Bu SMB hedeflerini denetlemeye yetkiliyim.')}</label>
       <p class="error-inline" id="tasks-smb-status" role="alert" aria-live="polite"></p>
      </div><div class="dialog-footer"><button class="button" type="button" data-action="close">${scanLauncherText('Cancel', 'Vazgeç')}</button><button class="button primary" type="submit">${icon('play')}${scanLauncherText('Start SMB scan', 'SMB taramasını başlat')}</button></div></form>`
  );
}

function scanLauncherAdDialog() {
  showDialog(
    dialogHeader(
      scanLauncherText('Start an Active Directory assessment', 'Active Directory denetimi başlat'),
      scanLauncherText(
        'Read-only directory assessment of one domain controller. Leave the credentials empty for unauthenticated discovery; certificate and allowlist options stay on the Active Directory page.',
        'Tek bir etki alanı denetleyicisinde salt okunur dizin değerlendirmesi. Kimlik doğrulamasız keşif için kimlik bilgilerini boş bırakın; sertifika ve izin listesi seçenekleri Active Directory sayfasındadır.'
      )
    ) +
      `<form id="tasks-ad-form"><div class="dialog-body">
       <div class="field"><label for="tasks-ad-dc">${scanLauncherText('Domain controller IP', 'Etki alanı denetleyicisi IP adresi')}</label><input id="tasks-ad-dc" name="dc_ip" required maxlength="45" spellcheck="false" placeholder="192.0.2.10"></div>
       <div class="field-row">
        <div class="field"><label for="tasks-ad-user">${scanLauncherText('Username (optional)', 'Kullanıcı adı (isteğe bağlı)')}</label><input id="tasks-ad-user" name="username" autocomplete="off" maxlength="512" spellcheck="false"></div>
        <div class="field"><label for="tasks-ad-password">${scanLauncherText('Password (optional)', 'Parola (isteğe bağlı)')}</label><input id="tasks-ad-password" name="password" type="password" autocomplete="new-password" maxlength="1024"></div>
       </div>
       <label class="checkbox-label"><input type="checkbox" name="authorized" required>${scanLauncherText('I am authorized to assess this domain controller.', 'Bu etki alanı denetleyicisini denetlemeye yetkiliyim.')}</label>
       <p class="error-inline" id="tasks-ad-status" role="alert" aria-live="polite"></p>
      </div><div class="dialog-footer"><button class="button" type="button" data-action="close">${scanLauncherText('Cancel', 'Vazgeç')}</button><button class="button primary" type="submit">${icon('play')}${scanLauncherText('Run read-only assessment', 'Salt okunur denetimi çalıştır')}</button></div></form>`
  );
}

function scanLauncherSyncSmbAuth(form) {
  const selected = form.elements.auth.value;
  for (const field of form.querySelectorAll('[data-tasks-smb-auth]')) {
    field.hidden = !field.dataset.tasksSmbAuth.split(/\s+/).includes(selected);
  }
}

function scanLauncherAction(element) {
  const action = element.dataset.action;
  if (action === 'tasks-scan-web') {
    scanLauncherWebDialog();
    return true;
  }
  if (action === 'tasks-scan-smb') {
    scanLauncherSmbDialog();
    return true;
  }
  if (action === 'tasks-scan-ad') {
    scanLauncherAdDialog();
    return true;
  }
  return false;
}

document.addEventListener('change', event => {
  if (event.target?.id !== 'tasks-smb-auth') return;
  const form = event.target.closest('#tasks-smb-scan-form');
  if (form) scanLauncherSyncSmbAuth(form);
});

document.addEventListener('submit', async event => {
  const form = event.target;
  if (!['tasks-web-scan-form', 'tasks-smb-scan-form', 'tasks-ad-form'].includes(form.id)) return;
  event.preventDefault();
  const workspace = currentWorkspaceId();
  const submit = form.querySelector('[type=submit]');
  const status = form.querySelector('[role=alert]');
  const current = () => workspace === currentWorkspaceId();
  if (submit.disabled) return;
  submit.disabled = true;

  if (form.id === 'tasks-web-scan-form') {
    if (typeof webScanBusy !== 'undefined' && webScanBusy) {
      status.textContent = scanLauncherText(
        'A web scan request is already being prepared.',
        'Zaten hazırlanan bir web tarama isteği var.'
      );
      submit.disabled = false;
      return;
    }
    status.textContent = scanLauncherText('Preparing web scan…', 'Web taraması hazırlanıyor…');
    const overrides = {
      targets: form.elements.targets.value,
      name: form.elements.name.value.trim(),
      profile: form.elements.profile.value,
      nuclei: form.elements.nuclei.checked,
      scheme: 'auto',
      port: '',
    };
    try {
      await webScanStartFromDraft(overrides, status);
    } finally {
      if (current()) {
        submit.disabled = false;
        if (form.isConnected && dialog.open) status.textContent = status.textContent || '';
      }
    }
    return;
  }

  if (form.id === 'tasks-smb-scan-form') {
    status.textContent = scanLauncherText('Starting SMB scan…', 'SMB taraması başlatılıyor…');
    const request = {
      name: form.elements.name.value.trim(),
      targets: form.elements.targets.value,
      auth: form.elements.auth.value,
      username: form.elements.username.value.trim(),
      password: form.elements.password.value,
      domain: form.elements.domain.value.trim(),
      nt_hash: form.elements.nt_hash.value.trim(),
      download: form.elements.download.checked,
      include_admin_shares: form.elements.include_admin_shares.checked,
      max_depth: Number(form.elements.max_depth.value || 3),
      authorized: form.elements.authorized.checked,
    };
    try {
      const result = await api('/api/smb-scan/start', request);
      if (!current()) return;
      form.elements.password.value = '';
      form.elements.nt_hash.value = '';
      if (typeof smbScanSelected === 'string') smbScanSelected = result.id;
      dialog.close();
      toast(scanLauncherText('SMB scan started', 'SMB taraması başladı'));
      location.hash = 'smb-scan';
    } catch (error) {
      if (current()) status.textContent = error.message;
    } finally {
      if (current() && form.isConnected) submit.disabled = false;
    }
    return;
  }

  status.textContent = scanLauncherText('Running read-only assessment…', 'Salt okunur denetim çalışıyor…');
  const fields = new FormData();
  fields.set('dc_ip', form.elements.dc_ip.value.trim());
  fields.set('hostname', '');
  fields.set('controllers', '');
  fields.set('domains', '');
  fields.set('scope', '');
  fields.set('dns', '');
  fields.set('username', form.elements.username.value);
  fields.set('password', form.elements.password.value);
  fields.set('ca_certificate', '');
  if (form.elements.authorized.checked) fields.set('authorized', 'on');
  let body;
  try {
    body = adAssessmentRequest(fields);
  } catch (error) {
    status.textContent = error.message;
    submit.disabled = false;
    return;
  }
  form.elements.password.value = '';
  try {
    const result = await api('/api/ad/assess', body, 120000);
    if (!current()) return;
    dialog.close();
    toast(scanLauncherText('Read-only assessment completed', 'Salt okunur denetim tamamlandı'));
    if (typeof adReportSelection === 'string') adReportSelection = result.id;
    location.hash = 'active-directory';
    if (typeof refreshAd === 'function') refreshAd(true);
  } catch (error) {
    if (current()) status.textContent = error.message;
  } finally {
    if (current() && form.isConnected) submit.disabled = false;
  }
});

function scanLauncherLifecycle() {
  const form = document.getElementById('tasks-smb-scan-form');
  if (form) scanLauncherSyncSmbAuth(form);
}
