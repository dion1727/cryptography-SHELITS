const PAGE_ORDER = ["home", "identity", "compose", "inbox", "pki", "lab"];
const PAGE_TITLES = {
  home: "Beranda",
  identity: "Identitas digital",
  compose: "Kirim pesan",
  inbox: "Kotak masuk",
  pki: "PKI dan sertifikat",
  lab: "Lab dan panduan"
};
let appState = null;
let currentUser = null;
let activeBox = "inbox";
let selectedMessageId = null;
let selectedDetail = null;
let toastTimer = null;

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function installPasswordVisibility() {
  $$('input[type="password"]').forEach((input) => {
    if (input.dataset.visibilityReady === "true") return;
    const wrapper = make("div", "password-field");
    input.parentNode.insertBefore(wrapper, input);
    wrapper.appendChild(input);

    const toggle = make("button", "password-toggle", "LIHAT");
    toggle.type = "button";
    toggle.setAttribute("aria-label", "Tampilkan password");
    toggle.setAttribute("aria-pressed", "false");
    toggle.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      toggle.textContent = show ? "SEMBUNYIKAN" : "LIHAT";
      toggle.setAttribute("aria-label", show ? "Sembunyikan password" : "Tampilkan password");
      toggle.setAttribute("aria-pressed", String(show));
    });
    wrapper.appendChild(toggle);
    input.dataset.visibilityReady = "true";
  });
}

function resetPasswordVisibility(form) {
  $$('input[data-visibility-ready="true"]', form).forEach((input) => {
    input.type = "password";
    const toggle = $(".password-toggle", input.parentElement);
    if (toggle) {
      toggle.textContent = "LIHAT";
      toggle.setAttribute("aria-label", "Tampilkan password");
      toggle.setAttribute("aria-pressed", "false");
    }
  });
}

function make(tag, className = "", text = null) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== null && text !== undefined) element.textContent = String(text);
  return element;
}

function replaceChildren(target, ...children) {
  const nodes = children.filter(Boolean);
  if (target.replaceChildren) return target.replaceChildren(...nodes);
  target.textContent = "";
  target.append(...nodes);
}

function link(href, label, className = "small-action") {
  const element = make("a", className, label);
  if (typeof href === "string" && href.trim()) {
    element.href = href;
  } else {
    element.setAttribute("aria-disabled", "true");
    element.classList.add("is-disabled");
    element.addEventListener("click", (event) => event.preventDefault());
  }
  return element;
}

function packageDownloadLinks(message) {
  const id = encodeURIComponent(message?.id || "");
  const urls = message?.download_urls || {};
  const base = id ? `/api/messages/${id}/download` : "";
  const group = make("div", "download-options");
  group.append(
    link(urls.txt || message?.download_url || (base ? `${base}?format=txt` : null), "Unduh TXT · utama", "small-action download-primary"),
    link(urls.sigmsg || (base ? `${base}?format=sigmsg` : null), "Paket SIGMSG", "small-action"),
    link(urls.json || (base ? `${base}?format=json` : null), "JSON", "small-action")
  );
  if (message?.attachment_name && base) {
    group.append(
      link(`/api/messages/${id}/attachment`, `Lampiran asli · ${message.attachment_name}`, "small-action")
    );
  }
  return group;
}

function infoRow(label, value) {
  const row = make("div", "root-info");
  row.append(make("span", "", label), make("strong", "", value));
  return row;
}

function emptyState(title, description) {
  const box = make("div", "empty-state");
  box.append(make("strong", "", title), make("span", "", description));
  return box;
}

function escapeText(value) {
  return String(value ?? "");
}

function formatDate(value) {
  if (!value) return "Waktu tidak tersedia";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("id-ID", {
    day: "2-digit", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit"
  }).format(date);
}

function showToast(message, type = "success") {
  const toast = $("#app-shell").hidden ? $("#auth-toast") : $("#toast");
  toast.textContent = message;
  toast.className = `toast show ${type}`;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.remove("show"), 3600);
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    cache: "no-store",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {})
    }
  });
  const type = response.headers.get("content-type") || "";
  if (!response.ok) {
    let message = `Permintaan gagal (${response.status}).`;
    if (type.includes("application/json")) {
      const data = await response.json();
      message = data.error || message;
    }
    throw new Error(message);
  }
  if (type.includes("application/json")) return response.json();
  return response;
}

function goToPage(name) {
  if (!PAGE_ORDER.includes(name)) return;
  $$(".page").forEach((page) => page.classList.toggle("active", page.dataset.page === name));
  $$("[data-page-link]").forEach((control) => {
    const active = control.dataset.pageLink === name;
    control.classList.toggle("active", active);
    if (active) control.setAttribute("aria-current", "page");
    else control.removeAttribute("aria-current");
  });
  const pageNumber = String(PAGE_ORDER.indexOf(name) + 1).padStart(2, "0");
  $("#page-current").textContent = pageNumber;
  const heroCurrent = $("#hero-current");
  if (heroCurrent) heroCurrent.textContent = pageNumber;
  $("#topbar-page-title").textContent = PAGE_TITLES[name];
  $("#sidebar").classList.remove("open");
  $("#mobile-menu").setAttribute("aria-expanded", "false");
  $("#main-content").scrollTop = 0;
}

function setBusy(button, busy, label) {
  if (!button) return;
  if (busy) {
    if (!button.dataset.busy) {
      button._savedNodes = Array.from(button.childNodes).map((item) => item.cloneNode(true));
    }
    button.dataset.busy = "1";
    button.disabled = true;
    button.textContent = label || "Memproses...";
  } else {
    button.disabled = false;
    if (button._savedNodes) {
      replaceChildren(button, ...button._savedNodes);
      delete button._savedNodes;
    }
    delete button.dataset.busy;
  }
}

function renderHome() {
  if (!appState) return;
  const ca = appState.ca;
  $("#home-ca-status").textContent = ca ? "Aktif" : "Belum dibuat";
  $("#home-ca-detail").textContent = ca
    ? `Berlaku sampai ${formatDate(ca.not_after)}`
    : "Buat Root CA untuk menerbitkan sertifikat.";
  $("#home-identity-count").textContent = appState.stats.identities;
  $("#home-outbox-count").textContent = appState.stats.outbox;
  $("#home-inbox-count").textContent = appState.stats.inbox;
  if (currentUser) {
    $("#sidebar-user-name").textContent = currentUser.name;
    $("#sidebar-user-email").textContent = currentUser.email;
    $("#sidebar-avatar").textContent = currentUser.name.slice(0, 1).toUpperCase();
  }
}

function renderIdentities() {
  const identities = appState?.identities || [];
  const user = appState?.user || currentUser;
  $("#identity-count").textContent = identities.length;
  $("#identity-profile-name").textContent = user?.name || "Nama pengguna";
  $("#identity-profile-email").textContent = user?.email || "email@shelits.local";
  $("#identity-profile-mark").textContent = (user?.name || "S").slice(0, 1).toUpperCase();

  const profileDetails = $("#identity-profile-details");
  const profileRows = [
    infoRow("Username", user?.username || "—"),
    infoRow("Alamat email", user?.email || "—"),
    infoRow("Sertifikat", identities.length ? "X.509 aktif" : "Belum tersedia"),
    infoRow("Pasangan kunci", "RSA 2048 bit")
  ];
  replaceChildren(profileDetails, ...profileRows);

  const list = $("#identity-list");
  if (!identities.length) {
    replaceChildren(list, emptyState("Sertifikat belum tersedia", "Daftarkan akun setelah Root CA dibuat."));
  } else {
    const rows = identities.map((item) => {
      const row = make("div", "identity-row");
      const details = make("div");
      details.append(
        make("div", "identity-name", item.name),
        make("div", "identity-email", item.email),
        make("div", "identity-meta", `Serial ${item.serial} · berlaku sampai ${formatDate(item.expires_at)}`)
      );
      const actions = make("div", "row-actions");
      actions.append(
        link(`/api/identities/${encodeURIComponent(item.id)}/csr`, "CSR PEM"),
        link(`/api/identities/${encodeURIComponent(item.id)}/certificate`, "Sertifikat PEM")
      );
      row.append(details, actions);
      return row;
    });
    replaceChildren(list, ...rows);
  }

  const select = $("#compose-sender");
  const options = [new Option("Identitas akun", ""), ...identities.map((item) =>
    new Option(`${item.name} · ${item.email}`, item.id)
  )];
  replaceChildren(select, ...options);
  if (identities.length) select.value = identities[0].id;
  select.disabled = identities.length <= 1;

  const datalist = $("#recipient-options");
  const contacts = appState?.contacts || [];
  replaceChildren(datalist, ...contacts.map((contact) => {
    const option = make("option");
    option.value = contact.email;
    option.label = `${contact.name} · @${contact.username}`;
    return option;
  }));

  const certs = $("#certificate-list");
  if (!identities.length) {
    replaceChildren(certs, emptyState("Belum ada sertifikat pengguna", "Sertifikat akan muncul setelah akun dibuat."));
  } else {
    const rows = identities.map((item) => {
      const row = make("div", "certificate-row");
      const details = make("div");
      details.append(
        make("strong", "", item.name),
        make("small", "", item.email),
        make("small", "", `Subject: ${item.subject}`),
        make("small", "", `Issuer: ${item.issuer}`),
        make("small", "", `SAN: ${item.san.join(", ")}`),
        make("small", "", `Basic Constraints: ${item.basic_constraints}`),
        make("small", "", `Key Usage: ${item.key_usage.join(", ")}`),
        make("small", "", `Serial: ${item.serial} · Berlaku sampai ${formatDate(item.expires_at)}`),
        make("code", "", `SHA-256 fingerprint · ${item.fingerprint}`)
      );
      row.append(details, link(`/api/identities/${encodeURIComponent(item.id)}/certificate`, "Unduh sertifikat"));
      return row;
    });
    replaceChildren(certs, ...rows);
  }
}

function renderPKI() {
  const ca = appState?.ca;
  const caCard = $("#ca-card");
  if (ca) {
    const title = make("h3", "", "Root CA siap digunakan");
    const description = make("p", "panel-description", "CA ini menandatangani sertifikat pengguna. Password CA diperlukan saat identitas baru diterbitkan.");
    const note = make("p", "field-note", "Kunci privat CA tersimpan terenkripsi pada komputer ini.");
    replaceChildren(
      caCard,
      title,
      description,
      infoRow("Nama", ca.subject),
      infoRow("Nomor seri", ca.serial),
      infoRow("Berlaku sampai", formatDate(ca.not_after)),
      infoRow("Fingerprint", `${ca.fingerprint.slice(0, 40)}…`),
      note
    );
    $("#download-root").hidden = false;
  } else {
    $("#download-root").hidden = true;
  }

  const roots = appState?.trusted_roots || [];
  $("#trusted-count").textContent = roots.length;
  const rootDetails = $("#root-details");
  if (!roots.length) {
    replaceChildren(rootDetails, emptyState("Belum ada Root CA", "Buat atau impor Root CA untuk memeriksa sertifikat."));
  } else {
    const rows = [];
    roots.forEach((root) => {
      rows.push(
        infoRow("Subject", root.subject),
        infoRow("Issuer", root.issuer),
        infoRow("Nomor seri", root.serial),
        infoRow("Berlaku sampai", formatDate(root.not_after)),
        infoRow("Basic Constraints", root.basic_constraints),
        infoRow("Key Usage", root.key_usage.join(", ")),
        infoRow("Fingerprint", `${root.fingerprint.slice(0, 40)}…`)
      );
    });
    replaceChildren(rootDetails, ...rows);
  }
}

function renderMessages() {
  const rows = appState?.[activeBox] || [];
  $("#inbox-count").textContent = rows.length;
  $$(".box-tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.box === activeBox));
  const list = $("#message-list");
  if (!rows.length) {
    replaceChildren(
      list,
      emptyState(
        activeBox === "inbox" ? "Kotak masuk kosong" : "Belum ada pesan terkirim",
        activeBox === "inbox" ? "Impor paket atau kirim pesan ke identitas lokal." : "Pesan yang sudah ditandatangani akan tercatat di sini."
      )
    );
    selectedMessageId = null;
    selectedDetail = null;
    renderDetailEmpty();
    return;
  }
  if (!rows.some((row) => row.id === selectedMessageId)) selectedMessageId = rows[0].id;
  const nodes = rows.map((row) => {
    const item = make("div", `message-row ${row.id === selectedMessageId ? "selected" : ""}`);
    item.dataset.messageId = row.id;
    item.setAttribute("role", "button");
    item.tabIndex = 0;
    const main = make("div", "message-row-main");
    main.append(
      make("strong", "", row.subject || "Pesan tanpa subjek"),
      make("small", "", `${activeBox === "inbox" ? "Dari" : "Kepada"} ${activeBox === "inbox" ? row.sender_email : row.recipient_email}`),
      make("small", "", `${row.sender_name || "Pengirim"}${row.attachment_name ? " · Lampiran: " + row.attachment_name : ""}`)
    );
    item.append(main, make("time", "", formatDate(row.sent_at)));
    item.addEventListener("click", () => selectMessage(row.id));
    item.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectMessage(row.id);
      }
    });
    return item;
  });
  replaceChildren(list, ...nodes);
  selectMessage(selectedMessageId, false);
}

function renderDetailEmpty() {
  const panel = $("#message-detail");
  const detail = make("div", "detail-empty");
  detail.append(
    make("span", "detail-mark", "S"),
    make("h3", "", "Pilih sebuah pesan"),
    make("p", "", "Hasil pemeriksaan sertifikat dan tanda tangan akan tampil di sini.")
  );
  replaceChildren(panel, detail);
}

async function selectMessage(id, refreshList = true) {
  selectedMessageId = id;
  if (refreshList) {
    $$(".message-row").forEach((row) => row.classList.toggle("selected", row.dataset.messageId === id));
  }
  try {
    const data = await api(`/api/messages/${encodeURIComponent(id)}`);
    if (selectedMessageId !== id) return;
    const payload = data.payload;
    const attachment = payload.attachment;
    const panel = $("#message-detail");

    const header = make("div", "message-content-head");
    const top = make("div", "panel-topline");
    top.append(make("span", "", "ISI PAKET PESAN"), make("span", "panel-code", data.signature_algorithm || "RSA-PSS"));
    header.append(
      top,
      make("h3", "", payload.subject || "Pesan tanpa subjek"),
      make("p", "", `Pengirim: ${payload.sender_name} · ${payload.sender_email}`),
      make("p", "", `Penerima: ${payload.recipient_email}`),
      make("p", "", `Dikirim: ${formatDate(payload.sent_at)}`)
    );

    const expectedField = make("div", "expected-email-field");
    const expectedLabel = make("label", "", "Email pengirim yang diharapkan (opsional)");
    expectedLabel.htmlFor = "expected-sender-email";
    const expectedInput = make("input");
    expectedInput.id = "expected-sender-email";
    expectedInput.type = "email";
    expectedInput.placeholder = "Contoh: orang-yang-dikenal@contoh.test";
    const expectedNote = make("small", "", "Isi jika penerima mengharapkan identitas tertentu. Jika kosong, aplikasi mencocokkan SAN dengan email yang tercantum pada pesan.");
    expectedField.append(expectedLabel, expectedInput, expectedNote);

    const grid = make("div", "verify-grid");
    const certCell = make("div", "verify-cell");
    certCell.append(make("span", "", "VALIDASI SERTIFIKAT"), make("strong", "", "Belum diperiksa"));
    const signatureCell = make("div", "verify-cell");
    signatureCell.append(make("span", "", "TANDA TANGAN"), make("strong", "", "Belum diperiksa"));
    grid.append(certCell, signatureCell);

    const bodyLabel = make("div", "metric-label", "ISI PESAN");
    const messageBody = make("div", "message-body", payload.message || "(Pesan hanya berisi lampiran.)");
    const reasonArea = make("div");
    let attachmentLink = null;
    let attachmentNotice = null;
    if (attachment) {
      attachmentNotice = make("div", "notice notice-gold");
      attachmentNotice.append(
        make("strong", "", "Lampiran"),
        make("span", "", `${attachment.name} · ${attachment.mime_type || "berkas"}`)
      );
    }

    const actions = make("div", "detail-actions");
    const verifyButton = make("button", "button button-red", "Verifikasi pesan");
    verifyButton.type = "button";
    verifyButton.id = "verify-message";
    verifyButton.addEventListener("click", verifySelectedMessage);
    actions.append(verifyButton);
    const packageLinks = make("div", "download-options detail-download-options");
    packageLinks.append(
      link(`/api/messages/${encodeURIComponent(id)}/download?format=txt`, "Unduh TXT · utama", "small-action download-primary"),
      link(`/api/messages/${encodeURIComponent(id)}/download?format=sigmsg`, "Paket SIGMSG", "small-action"),
      link(`/api/messages/${encodeURIComponent(id)}/download?format=json`, "JSON", "small-action")
    );
    actions.append(packageLinks);
    if (attachment) {
      attachmentLink = link(`/api/messages/${encodeURIComponent(id)}/attachment`, `Unduh lampiran · ${attachment.name}`, "small-action");
      attachmentLink.hidden = activeBox !== "outbox";
      actions.append(attachmentLink);
    }
    replaceChildren(panel, header, expectedField, grid, bodyLabel, messageBody, attachmentNotice, reasonArea, actions);
    selectedDetail = { id, grid, reasonArea, attachmentLink, expectedEmailInput: expectedInput };
  } catch (error) {
    if (selectedMessageId !== id) return;
    replaceChildren($("#message-detail"), emptyState("Pesan tidak dapat dibuka", error.message));
  }
}

async function verifySelectedMessage() {
  if (!selectedMessageId) return;
  const id = selectedMessageId;
  const button = $("#verify-message");
  setBusy(button, true, "Memeriksa...");
  try {
    const expectedEmail = selectedDetail?.expectedEmailInput?.value.trim() || "";
    const result = await api(`/api/messages/${encodeURIComponent(id)}/verify`, {
      method: "POST",
      body: JSON.stringify({ expected_sender_email: expectedEmail })
    });
    if (!selectedDetail || selectedDetail.id !== id) return;
    const certCell = make("div", `verify-cell ${result.certificate_valid ? "good" : "bad"}`);
    certCell.append(
      make("span", "", "VALIDASI SERTIFIKAT"),
      make("strong", "", result.certificate_valid ? "Valid dan dipercaya" : "Tidak dipercaya")
    );
    const signatureCell = make("div", `verify-cell ${result.signature_valid ? "good" : "bad"}`);
    signatureCell.append(
      make("span", "", "TANDA TANGAN"),
      make("strong", "", result.signature_valid ? "Cocok dengan pesan" : "Tidak cocok")
    );
    replaceChildren(selectedDetail.grid, certCell, signatureCell);

    const reason = make("div", `notice ${result.accepted ? "notice-gold" : "notice-dark"}`);
    reason.append(
      make("strong", "", result.accepted ? "Pesan diterima" : "Pesan ditolak"),
      make("span", "", (result.reasons || []).join(" "))
    );
    const reasonNodes = [reason];
    if (result.signer) {
      reasonNodes.push(make("p", "field-note", `Penanda tangan: ${result.signer.name} · ${result.signer.email}`));
    }
    replaceChildren(selectedDetail.reasonArea, ...reasonNodes);
    if (selectedDetail.attachmentLink) selectedDetail.attachmentLink.hidden = !result.accepted;
    showToast(result.accepted ? "Sertifikat dan tanda tangan valid." : "Pesan ditolak. Periksa rincian verifikasi.", result.accepted ? "success" : "error");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    if (button.isConnected) setBusy(button, false);
  }
}

async function refreshState() {
  appState = await api("/api/state");
  renderHome();
  renderIdentities();
  renderPKI();
  renderMessages();
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunk = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunk));
  }
  return btoa(binary);
}

$("#mobile-menu").addEventListener("click", () => {
  const open = !$("#sidebar").classList.contains("open");
  $("#sidebar").classList.toggle("open", open);
  $("#mobile-menu").setAttribute("aria-expanded", String(open));
});

$$("[data-page-link]").forEach((control) => {
  control.addEventListener("click", () => goToPage(control.dataset.pageLink));
});

$("#ca-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  const password = $("#ca-password").value;
  if (password !== $("#ca-confirm").value) {
    showToast("Konfirmasi password Root CA tidak sama.", "error");
    return;
  }
  setBusy(button, true, "Membuat Root CA...");
  try {
    await api("/api/ca/create", {
      method: "POST",
      body: JSON.stringify({ name: $("#ca-name").value.trim(), password })
    });
    $("#ca-form").reset();
    await refreshState();
    showToast("Root CA berhasil dibuat dan ditambahkan ke trust store.");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
});

$("#compose-attachment").addEventListener("change", () => {
  const file = $("#compose-attachment").files[0];
  const output = $("#attachment-name");
  if (!file) {
    output.hidden = true;
    output.textContent = "";
    return;
  }
  output.hidden = false;
  output.textContent = `${file.name} · ${(file.size / 1024).toFixed(1)} KB`;
  if (file.size > 4 * 1024 * 1024) {
    showToast("Ukuran lampiran melebihi batas 4 MB.", "error");
    $("#compose-attachment").value = "";
    output.hidden = true;
  }
});

$("#compose-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#sign-send-button");
  const file = $("#compose-attachment").files[0];
  let attachment = null;
  if (file) {
    if (file.size > 4 * 1024 * 1024) {
      showToast("Ukuran lampiran maksimal 4 MB.", "error");
      return;
    }
    attachment = {
      name: file.name,
      mime_type: file.type || "application/octet-stream",
      data_b64: toBase64(await file.arrayBuffer())
    };
  }
  const body = {
    sender_id: $("#compose-sender").value,
    recipient_email: $("#compose-recipient").value.trim(),
    subject: $("#compose-subject").value.trim(),
    message: $("#compose-message").value,
    password: $("#compose-password").value,
    attachment
  };
  setBusy(button, true, "Menandatangani...");
  try {
    const responseData = await api("/api/messages/send", { method: "POST", body: JSON.stringify(body) });
    const result = responseData.message || responseData;
    const resultBox = $("#send-result");
    const title = make("strong", "", "Paket pesan berhasil dibuat");
    const description = make("p", "", "Pesan ditandatangani dengan RSA-PSS dan SHA-256.");
    const delivery = make("p", "", result.local_delivery
      ? "Penerima terdaftar di aplikasi lokal. Pesan juga tersedia di kotak masuk."
      : "Paket siap dikirim kepada penerima. Format utama unduhan adalah TXT.");
    const downloadHeading = make("span", "download-heading", "UNDUH PAKET");
    const downloads = packageDownloadLinks(result);
    replaceChildren(resultBox, title, description, delivery, downloadHeading, downloads);
    resultBox.hidden = false;
    $("#compose-password").value = "";
    $("#compose-message").value = "";
    $("#compose-attachment").value = "";
    $("#attachment-name").hidden = true;
    await refreshState();
    showToast("Pesan berhasil ditandatangani.");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
});

$("#import-package").addEventListener("change", async () => {
  const file = $("#import-package").files[0];
  if (!file) return;
  try {
    if (file.size > 8 * 1024 * 1024) throw new Error("Paket pesan melebihi batas 8 MB.");
    const packageData = JSON.parse(await file.text());
    await api("/api/messages/import", { method: "POST", body: JSON.stringify({ package: packageData }) });
    activeBox = "inbox";
    selectedMessageId = null;
    await refreshState();
    goToPage("inbox");
    showToast("Paket berhasil diimpor. Jalankan verifikasi sebelum menerima pesan.");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    $("#import-package").value = "";
  }
});

$$(".box-tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    activeBox = tab.dataset.box;
    selectedMessageId = null;
    renderMessages();
  });
});

$("#import-root-button").addEventListener("click", async () => {
  const file = $("#import-root-file").files[0];
  if (!file) {
    showToast("Pilih sertifikat Root CA terlebih dahulu.", "error");
    return;
  }
  try {
    const certificate_pem = await file.text();
    await api("/api/trust/import", { method: "POST", body: JSON.stringify({ certificate_pem }) });
    $("#import-root-file").value = "";
    await refreshState();
    showToast("Root CA berhasil diverifikasi dan ditambahkan ke trust store.");
  } catch (error) {
    showToast(error.message, "error");
  }
});

$("#run-tests").addEventListener("click", async () => {
  const button = $("#run-tests");
  setBusy(button, true, "Menjalankan...");
  try {
    const result = await api("/api/tests/run", { method: "POST", body: "{}" });
    const container = $("#test-results");
    const header = make("div", "test-header");
    header.append(
      make("span", "", "SKENARIO"),
      make("span", "", "PKI"),
      make("span", "", "SIGNATURE"),
      make("span", "", "HASIL")
    );
    const rows = result.rows.map((row) => {
      const line = make("div", "test-row");
      const scenario = make("div");
      scenario.append(make("strong", "", row.scenario), make("small", "", row.explanation));
      line.append(
        scenario,
        make("span", "", row.pki ? "Valid" : "Gagal"),
        make("span", "", row.signature ? "Valid" : "Gagal"),
        make("span", `test-result ${row.accepted ? "" : "reject"}`, row.accepted ? "Terima" : "Tolak")
      );
      return line;
    });
    const summary = make("div", "notice notice-gold");
    summary.append(
      make("strong", "", `${result.passed} dari ${result.total} skenario sesuai harapan`),
      make("span", "", result.note)
    );
    replaceChildren(container, header, ...rows, summary);
    showToast(`Pengujian selesai. ${result.passed} dari ${result.total} skenario sesuai hasil yang diharapkan.`);
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
});

function setAuthMode(mode) {
  const register = mode === "register";
  $("#login-form").hidden = register;
  $("#register-form").hidden = !register;
  $("#auth-switch-login").hidden = register;
  $("#auth-switch-register").hidden = !register;
  $("#auth-eyebrow").textContent = register ? "PENDAFTARAN IDENTITAS DIGITAL" : "DIGITAL SIGNATURE & PKI";
  $("#auth-heading").textContent = register ? "Buat akun SHELITS" : "Masuk ke akun";
  $("#auth-description").textContent = register
    ? "Daftarkan akun untuk mendapatkan identitas digital dan sertifikat X.509."
    : "Gunakan akun untuk mengirim pesan bertanda tangan atau memeriksa pesan yang diterima.";
}

async function initializeAuth() {
  const status = await api("/api/auth/status");
  $("#auth-setup").hidden = !status.setup_required;
  if (status.authenticated) {
    currentUser = status.user;
    activeBox = "inbox";
    selectedMessageId = null;
    $("#auth-screen").hidden = true;
    $("#app-shell").hidden = false;
    await refreshState();
    goToPage("home");
    return;
  }
  currentUser = null;
  appState = null;
  $("#app-shell").hidden = true;
  $("#auth-screen").hidden = false;
  if (status.setup_required) {
    setAuthMode("register");
    $("#register-form").hidden = true;
    $("#auth-switch-login").hidden = true;
    $("#auth-switch-register").hidden = true;
    $("#auth-eyebrow").textContent = "PENGATURAN AWAL";
    $("#auth-heading").textContent = "Persiapan awal";
    $("#auth-description").textContent = "Buat Root CA terlebih dahulu. Setelah itu, daftarkan akun Dion dan Paskal.";
  } else {
    setAuthMode(status.has_accounts ? "login" : "register");
    $("#auth-switch-register").hidden = !status.has_accounts;
  }
}

$("#show-register").addEventListener("click", () => setAuthMode("register"));
$("#show-login").addEventListener("click", () => setAuthMode("login"));

$("#auth-ca-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#setup-ca-button");
  const password = $("#auth-ca-password").value;
  if (password !== $("#auth-ca-confirm").value) {
    showToast("Konfirmasi password Root CA tidak sama.", "error");
    return;
  }
  setBusy(button, true, "Membuat Root CA...");
  try {
    await api("/api/ca/create", {
      method: "POST",
      body: JSON.stringify({ name: $("#auth-ca-name").value.trim(), password })
    });
    $("#auth-ca-form").reset();
    await initializeAuth();
    showToast("Root CA siap. Sekarang daftarkan akun pertama.");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
});

$("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#register-button");
  const body = {
    username: $("#register-username").value.trim(),
    name: $("#register-name").value.trim(),
    email: $("#register-email").value.trim(),
    password: $("#register-password").value,
    ca_password: $("#register-ca-password").value
  };
  setBusy(button, true, "Membuat akun dan sertifikat...");
  try {
    const result = await api("/api/auth/register", { method: "POST", body: JSON.stringify(body) });
    currentUser = result.user;
    $("#register-form").reset();
    resetPasswordVisibility($("#register-form"));
    await initializeAuth();
    showToast(`Akun ${result.user.username} berhasil dibuat.`);
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
});

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#login-button");
  const body = {
    username: $("#login-username").value.trim(),
    password: $("#login-password").value
  };
  setBusy(button, true, "Memeriksa akun...");
  try {
    const result = await api("/api/auth/login", { method: "POST", body: JSON.stringify(body) });
    currentUser = result.user;
    $("#login-form").reset();
    resetPasswordVisibility($("#login-form"));
    await initializeAuth();
    showToast(`Selamat datang, ${result.user.name}.`);
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
});

$("#logout-button").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST", body: "{}" });
    await initializeAuth();
    showToast("Kamu sudah keluar dari akun.");
  } catch (error) {
    showToast(error.message, "error");
  }
});

installPasswordVisibility();
initializeAuth().catch((error) => showToast(`Aplikasi belum dapat dimuat: ${error.message}`, "error"));
