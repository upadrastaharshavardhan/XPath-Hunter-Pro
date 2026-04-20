/**
 * XPath Hunter Pro — Popup Script
 */

let capturedData = [];
let selectedIndex = -1;

// ── On load: sync status ─────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  syncStatus();
  loadCaptured();
});

// ── Listen for new captures from content script (via background) ─────────────
chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === 'ELEMENT_CAPTURED') {
    capturedData.push(msg.record);
    renderList();
  }
});

// ── Toggle capture mode ───────────────────────────────────────────────────────
function toggleCapture() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0]) return;
    chrome.tabs.sendMessage(tabs[0].id, { type: 'TOGGLE' }, (res) => {
      const isActive = res?.active || false;
      const btn = document.getElementById('toggleBtn');
      if (isActive) {
        btn.textContent = '⏹ Deactivate Capture';
        btn.className = 'toggle-btn active';
      } else {
        btn.textContent = '▶ Activate Capture Mode';
        btn.className = 'toggle-btn inactive';
      }
    });
  });
}

function syncStatus() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0]) return;
    chrome.tabs.sendMessage(tabs[0].id, { type: 'GET_STATUS' }, (res) => {
      if (chrome.runtime.lastError || !res) return;
      const btn = document.getElementById('toggleBtn');
      if (res.active) {
        btn.textContent = '⏹ Deactivate Capture';
        btn.className = 'toggle-btn active';
      }
    });
  });
}

function loadCaptured() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0]) return;
    chrome.tabs.sendMessage(tabs[0].id, { type: 'GET_CAPTURED' }, (res) => {
      if (chrome.runtime.lastError || !res) return;
      capturedData = res.captured || [];
      renderList();
    });
  });
}

// ── Render element list ───────────────────────────────────────────────────────
function renderList() {
  const list = document.getElementById('elementsList');
  const empty = document.getElementById('emptyMsg');
  const badge = document.getElementById('countBadge');
  badge.textContent = capturedData.length;

  if (capturedData.length === 0) {
    list.innerHTML = '';
    list.appendChild(empty);
    document.getElementById('detailPane').style.display = 'none';
    return;
  }
  empty.remove();

  list.innerHTML = '';
  capturedData.forEach((rec, i) => {
    const card = document.createElement('div');
    card.className = 'el-card' + (i === selectedIndex ? ' selected' : '');
    card.innerHTML = `
      <div>
        <span class="el-tag">&lt;${rec.tag}&gt;</span>
        ${rec.id ? `<span class="el-id"> #${rec.id}</span>` : ''}
        <span style="color:#7986CB; font-size:10px; float:right">#${i+1}</span>
      </div>
      <div class="el-text">${rec.xpath}</div>
    `;
    card.onclick = () => selectElement(i);
    list.appendChild(card);
  });
  list.scrollTop = list.scrollHeight;
}

function selectElement(i) {
  selectedIndex = i;
  const rec = capturedData[i];
  document.getElementById('d_xpath').value = rec.xpath || '';
  document.getElementById('d_css').value  = rec.css   || '';
  document.getElementById('d_tag').value  = rec.tag   || '';
  document.getElementById('d_id').value   = rec.id    || '';
  document.getElementById('d_text').value = rec.text  || '';
  document.getElementById('detailPane').style.display = 'block';
  renderList(); // refresh selection highlight
}

function copyField(id) {
  const val = document.getElementById(id).value;
  navigator.clipboard.writeText(val).catch(() => {});
}

// ── Export functions ──────────────────────────────────────────────────────────
function exportCSV() {
  if (!capturedData.length) return;
  const headers = ['tag','id','classes','text','xpath','css','href','timestamp','url'];
  const rows = capturedData.map(r =>
    headers.map(h => `"${(r[h] || '').replace(/"/g, '""')}"`).join(',')
  );
  const content = [headers.join(','), ...rows].join('\n');
  download(content, 'xpath_capture.csv', 'text/csv');
}

function exportTXT() {
  if (!capturedData.length) return;
  let out = `XPath Hunter Pro — Export\nDate: ${new Date().toISOString()}\n${'='.repeat(60)}\n\n`;
  capturedData.forEach((r, i) => {
    out += `[${i+1}] <${r.tag}>\n`;
    out += `  XPath  : ${r.xpath}\n`;
    out += `  CSS    : ${r.css}\n`;
    out += `  ID     : ${r.id}\n`;
    out += `  Text   : ${r.text}\n`;
    out += `  URL    : ${r.url}\n`;
    out += `  Time   : ${r.timestamp}\n`;
    out += `${'-'.repeat(60)}\n`;
  });
  download(out, 'xpath_capture.txt', 'text/plain');
}

function download(content, filename, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

function clearAll() {
  capturedData = [];
  selectedIndex = -1;
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0]) return;
    chrome.tabs.sendMessage(tabs[0].id, { type: 'CLEAR' });
  });
  renderList();
  document.getElementById('emptyMsg').textContent = 'Cleared. Click elements to start capturing again.';
  document.getElementById('elementsList').appendChild(document.getElementById('emptyMsg'));
}
