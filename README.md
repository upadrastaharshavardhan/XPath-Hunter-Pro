# XPath Hunter Pro

A professional-grade XPath and CSS selector extraction toolkit.
Includes both a **Python + Selenium desktop app** and a **Chrome Extension**.

---

## 🐍 Python Desktop App

### Requirements
```
selenium>=4.18.0
webdriver-manager>=4.0.0
```

Install with:
```bash
pip install -r requirements.txt
```

### Running
```bash
python xpath_tool.py
```

### How to Use

1. **Enter a URL** in the top bar and click **Launch** — a real Chrome window opens.
2. Click **⏵ Start Polling** in the GUI to begin listening for clicks.
3. **Click any element** in the browser window — it's instantly captured.
4. Select a row in the table to see full detail on the right panel, including:
   - XPath (ID-based, attribute-based, relative variants)
   - CSS Selector
   - Tag, ID, classes, text, attributes
5. Use **Export CSV** / **Export TXT** to save results.
6. Use **Clear All** to reset.

### Features
| Feature | Details |
|---|---|
| Hover highlight | Orange outline + tooltip on every hovered element |
| Click capture | Green flash + instant panel entry |
| XPath variants | ID-based · attribute-based · relative · absolute |
| CSS selectors | Auto-generated alongside XPath |
| Export formats | .txt (human-readable) + .csv (structured) |
| SPA support | Auto re-injects JS after navigation |
| Multi-tab safe | Each session is isolated |

---

## 🧩 Chrome Extension

### Installation (Developer Mode)
1. Open `chrome://extensions/`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `chrome_extension/` folder

### How to Use
1. Navigate to any website.
2. Click the ⚡ **XPath Hunter Pro** icon in the toolbar.
3. Click **▶ Activate Capture Mode** — cursor becomes a crosshair.
4. Hover over elements to see live XPath tooltip; **click** to capture.
5. View captured elements in the popup panel.
6. Click any row to see full XPath + CSS detail.
7. Use **↓ CSV**, **↓ TXT**, or **🗑 Clear** as needed.

### Extension Files
```
chrome_extension/
├── manifest.json   — Extension config (Manifest V3)
├── content.js      — Injected into every page; handles highlight + capture
├── background.js   — Service worker; message relay
├── popup.html      — Popup UI
└── popup.js        — Popup logic + export
```

---

## XPath Generation Logic (Priority Order)

1. **ID-based** — `//*[@id="value"]` (most stable, shortest)
2. **Unique attribute** — `//tag[@data-testid="value"]` etc.
3. **Class-based** — `//tag[@class="..."]` (only if unique on page)
4. **Relative path** — `//parent/child[n]` (fallback)

---

## Converting to a Puppeteer / Playwright version

```js
// Puppeteer equivalent
const page = await browser.newPage();
await page.goto(url);
await page.exposeFunction('onCapture', (record) => console.log(record));
await page.evaluate(() => {
  document.addEventListener('click', (e) => {
    window.onCapture({ tag: e.target.tagName, ... });
  }, true);
});
```

---

## Troubleshooting

**ChromeDriver not found**: Install via `pip install webdriver-manager` (already in requirements).  
**Injection stops after navigation**: Click **Navigate** in the GUI instead of typing in the browser bar; this re-injects the JS.  
**Elements not captured**: Ensure **Polling** is active (green indicator).
