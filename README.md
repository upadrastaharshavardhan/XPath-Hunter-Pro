# ⚡ XPath Hunter Pro


<img width="1983" height="793" alt="image" src="https://github.com/user-attachments/assets/f50707d6-5256-4ea9-bdb4-09b355505d6f" />


### Professional XPath & CSS Selector Intelligence Toolkit for Modern Web Automation

**XPath Hunter Pro** is a developer-focused locator extraction and inspection toolkit designed for **QA Engineers, SDETs, Automation Engineers, and Web Developers**.

Capture web elements directly from a live browser and instantly generate **multiple XPath strategies, CSS selectors, element metadata, and automation-ready locator information**.

Built for modern automation workflows with support for:

* 🐍 Python + Selenium Desktop Application
* 🧩 Chrome Extension
* 🌐 Modern SPAs
* 🔄 Dynamic DOM applications
* 🎯 XPath & CSS locator generation
* 📊 CSV / TXT export
* 🖱️ Real-time hover inspection
* ⚡ Instant click capture
* 🧠 Intelligent locator prioritization

---

## 🚀 Why XPath Hunter Pro?

Writing reliable locators manually is one of the most repetitive parts of UI automation.

Instead of repeatedly opening DevTools, inspecting DOM nodes, copying XPath, modifying selectors, checking uniqueness, and creating CSS alternatives, XPath Hunter Pro turns the process into an interactive workflow:

```text
                 ┌──────────────────────┐
                 │    Open Web Page     │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │ Activate Capture     │
                 │       Mode           │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │ Hover Over Element   │
                 └──────────┬───────────┘
                            │
                     Live Highlight
                            │
                            ▼
                 ┌──────────────────────┐
                 │ Click Element        │
                 └──────────┬───────────┘
                            │
                            ▼
             ┌──────────────────────────────┐
             │ Locator Intelligence Engine  │
             └──────────────┬───────────────┘
                            │
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
          XPath           CSS          Metadata
              │             │             │
              └─────────────┼─────────────┘
                            ▼
                 ┌──────────────────────┐
                 │ Review & Validate   │
                 └──────────┬───────────┘
                            │
                            ▼
                 ┌──────────────────────┐
                 │ Export / Automate   │
                 └──────────────────────┘
```

---

# ✨ Core Capabilities

| Capability                 | Description                                                  |
| -------------------------- | ------------------------------------------------------------ |
| 🎯 Smart XPath Generation  | Generates multiple XPath strategies for the selected element |
| 🎨 CSS Selector Generation | Automatically creates CSS alternatives                       |
| 🖱️ Click Capture          | Capture elements directly by clicking them                   |
| 🔍 Hover Inspection        | Highlight elements while inspecting the page                 |
| 🧬 Element Intelligence    | Extract tag, ID, class, text and attributes                  |
| 🧪 Locator Variants        | Generate ID, attribute, class, relative and absolute paths   |
| 🌐 SPA Support             | Designed to survive dynamic navigation and DOM changes       |
| 🗂️ Multi-Tab Support      | Keeps browser sessions isolated                              |
| 📤 CSV Export              | Structured locator data for automation teams                 |
| 📝 TXT Export              | Human-readable locator documentation                         |
| ⚡ Real-Time Feedback       | Visual feedback during hover and capture                     |
| 🧩 Chrome Extension        | Inspect directly inside Chrome                               |
| 🐍 Desktop Application     | Full Selenium-powered locator workstation                    |

---

# 🏗️ Product Architecture

XPath Hunter Pro consists of two complementary interfaces built around the same locator-generation concept.

```text
                         XPath Hunter Pro
                                │
                 ┌──────────────┴──────────────┐
                 │                             │
                 ▼                             ▼
       Python Desktop App             Chrome Extension
                 │                             │
                 ▼                             ▼
            Selenium                    Content Script
                 │                             │
                 └──────────────┬──────────────┘
                                │
                                ▼
                     Element Inspection
                                │
                                ▼
                  Locator Generation Engine
                                │
             ┌──────────────────┼──────────────────┐
             │                  │                  │
             ▼                  ▼                  ▼
          XPath                CSS             Metadata
             │                  │                  │
             └──────────────────┼──────────────────┘
                                │
                                ▼
                       Validation / Review
                                │
                     ┌──────────┴──────────┐
                     ▼                     ▼
                   CSV                   TXT
```

---

# 🐍 Python Desktop Application

The desktop application provides a dedicated locator-inspection workspace backed by Selenium.

## Requirements

```text
Python 3.9+
Chrome
selenium>=4.18.0
webdriver-manager>=4.0.0
```

## Installation

Clone the repository:

```bash
git clone https://github.com/<your-username>/xpath-hunter-pro.git
cd xpath-hunter-pro
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Or:

```bash
pip install selenium webdriver-manager
```

## Start the Application

```bash
python xpath_tool.py
```

---

# 🖥️ Desktop Application Workflow

### Step 1 — Enter Target URL

Enter the application URL in the URL field.

```text
https://example.com
```

Click:

```text
Launch
```

A Chrome session will be started automatically.

---

### Step 2 — Start Capture

Click:

```text
⏵ Start Polling
```

The application begins monitoring the browser for element interactions.

---

### Step 3 — Inspect Elements

Move the cursor over elements.

XPath Hunter Pro provides visual feedback using:

```text
Hover
  ↓
Element Highlight
  ↓
Locator Information
```

---

### Step 4 — Capture Element

Click any element.

The selected element is immediately added to the locator table.

---

### Step 5 — Inspect Locator Details

Selecting a captured row exposes detailed information such as:

```text
Element
├── Tag
├── ID
├── Classes
├── Visible Text
├── Attributes
├── XPath
│   ├── ID-based
│   ├── Attribute-based
│   ├── Relative
│   └── Absolute
└── CSS Selector
```

---

### Step 6 — Export

Export the captured locator information as:

```text
CSV
TXT
```

This makes the captured information reusable for:

* Selenium
* Playwright
* Cypress
* Puppeteer
* Robot Framework
* Manual test documentation
* Automation framework development

---

# 🧩 Chrome Extension

XPath Hunter Pro also provides a browser-native Chrome Extension for faster locator discovery.

## Installation

Open Chrome:

```text
chrome://extensions/
```

Then:

1. Enable **Developer mode**
2. Click **Load unpacked**
3. Select the `chrome_extension/` directory
4. Pin **XPath Hunter Pro** to the toolbar

---

# ⚡ Chrome Extension Workflow

```text
Open Website
     │
     ▼
Click XPath Hunter Pro
     │
     ▼
Activate Capture Mode
     │
     ▼
Crosshair Cursor
     │
     ▼
Hover Element
     │
     ▼
Live XPath Tooltip
     │
     ▼
Click Element
     │
     ▼
Element Captured
     │
     ▼
Inspect XPath + CSS
     │
     ▼
Export
```

---

# 📦 Extension Structure

```text
chrome_extension/
│
├── manifest.json
│   └── Manifest V3 configuration
│
├── content.js
│   └── DOM inspection
│   └── Hover detection
│   └── Element highlighting
│   └── Click capture
│
├── background.js
│   └── Service worker
│   └── Message communication
│
├── popup.html
│   └── Extension interface
│
└── popup.js
    └── Captured element management
    └── Locator display
    └── CSV export
    └── TXT export
```

---

# 🧠 Locator Generation Engine

XPath Hunter Pro does not rely on a single XPath.

Instead, it attempts multiple locator strategies and prioritizes them based on usefulness and uniqueness.

## Locator Priority

```text
                    Selected Element
                           │
                           ▼
                    ┌─────────────┐
                    │ Has ID?     │
                    └──────┬──────┘
                           │
                    YES ───┴─── NO
                     │          │
                     ▼          ▼
               ID-based     Unique Attribute?
                                │
                         YES ───┴─── NO
                          │          │
                          ▼          ▼
                    Attribute    Unique Class?
                                      │
                               YES ───┴─── NO
                                │          │
                                ▼          ▼
                              Class    Relative Path
                                           │
                                           ▼
                                      Absolute Path
```

---

# 🎯 XPath Strategies

## 1. ID-Based XPath

Preferred when a stable unique ID exists.

```xpath
//*[@id="login-button"]
```

Advantages:

* Short
* Readable
* Usually fast
* Easy to maintain

---

## 2. Attribute-Based XPath

For attributes such as:

```text
data-testid
data-test
name
aria-label
role
placeholder
title
```

Example:

```xpath
//button[@data-testid="login"]
```

---

## 3. Class-Based XPath

Used when the class combination uniquely identifies the element.

```xpath
//button[@class="login-button"]
```

Class-based selectors are only preferred when uniqueness can be established.

---

## 4. Relative XPath

When stronger identifiers are unavailable:

```xpath
//form//button[1]
```

or:

```xpath
//div[@role="dialog"]//button[@type="submit"]
```

---

## 5. Absolute XPath

Used primarily as a fallback:

```xpath
/html/body/div/main/section/form/button
```

Absolute XPath should generally be treated as a lower-priority strategy because DOM restructuring can easily invalidate it.

---

# 🎨 CSS Selector Generation

XPath Hunter Pro generates CSS alternatives alongside XPath.

Examples:

```css
#login-button
```

```css
button[data-testid="login"]
```

```css
form button[type="submit"]
```

This makes the captured locator useful across different automation ecosystems.

---

# 🔬 Element Intelligence

Every captured element can expose structured information.

```text
┌──────────────────────────────────┐
│ Element Intelligence             │
├──────────────────────────────────┤
│ Tag:        BUTTON               │
│ ID:         login-button         │
│ Classes:    primary submit       │
│ Text:       Login                │
│ Role:       button               │
│ Type:       submit               │
│ Name:       login                │
│ Data-Test:  login-submit        │
└──────────────────────────────────┘
```

This information helps engineers select the most maintainable locator rather than blindly copying a generated XPath.

---

# 🖱️ Visual Interaction Model

XPath Hunter Pro provides immediate visual feedback.

### Hover

```text
Mouse → Element
          │
          ▼
    Detect DOM Node
          │
          ▼
    Highlight Element
          │
          ▼
 Display Locator Tooltip
```

### Click

```text
Click
  │
  ▼
Capture DOM Element
  │
  ▼
Generate Locators
  │
  ├── XPath
  ├── CSS
  └── Metadata
  │
  ▼
Add to Capture Table
```

---

# 📊 Capture Table

Captured elements can be organized in a structured table.

| # | Element | ID       | Class      | XPath                       | CSS                      |
| - | ------- | -------- | ---------- | --------------------------- | ------------------------ |
| 1 | Button  | login    | primary    | `//*[@id="login"]`          | `#login`                 |
| 2 | Input   | username | form-input | `//input[@name="username"]` | `input[name="username"]` |
| 3 | Link    | forgot   | link       | `//*[@id="forgot"]`         | `#forgot`                |

Selecting a row opens the complete locator information.

---

# 📤 Export

## CSV

Useful for:

* Locator repositories
* Test-data preparation
* Automation framework development
* Documentation
* Bulk analysis

Example:

```text
Element,Tag,ID,XPath,CSS,Text
Login Button,BUTTON,login,//*[@id="login"],#login,Login
```

## TXT

Human-readable format for quickly sharing locator information.

```text
Element: Login Button

Tag:
BUTTON

ID:
login

XPath:
//*[@id="login"]

CSS:
#login
```

---

# 🌐 Modern Web Application Support

XPath Hunter Pro is designed with modern web applications in mind.

### SPA Applications

Supports dynamic applications where navigation can happen without a complete page refresh.

Typical environments include:

* React
* Angular
* Vue
* Next.js
* Other JavaScript-driven applications

The desktop application can re-inject its inspection logic when navigation changes the document context.

---

# 🗂️ Multi-Tab Awareness

Browser interactions may involve multiple tabs or windows.

XPath Hunter Pro is designed to keep sessions isolated so that locator captures remain associated with the relevant browser context.

---

# 🧪 Automation Framework Compatibility

Generated locators can be adapted to virtually any UI automation framework.

### Selenium

```python
driver.find_element(
    By.XPATH,
    '//*[@id="login"]'
)
```

### Playwright

```python
page.locator('//*[@id="login"]')
```

### Playwright CSS

```python
page.locator('#login')
```

### Puppeteer

```javascript
await page.locator('#login');
```

### Cypress

```javascript
cy.get('#login');
```

The tool focuses on **locator discovery**, allowing the resulting selectors to be integrated into the framework of your choice.

---

# 🤖 Puppeteer / Playwright Integration Concept

A browser automation implementation can expose captured element information back to the automation process.

Example:

```javascript
const page = await browser.newPage();

await page.goto(url);

await page.exposeFunction(
    'onCapture',
    (record) => {
        console.log(record);
    }
);

await page.evaluate(() => {
    document.addEventListener(
        'click',
        (event) => {
            window.onCapture({
                tag: event.target.tagName,
                id: event.target.id,
                text: event.target.innerText
            });
        },
        true
    );
});
```

This makes XPath Hunter Pro's locator-generation approach suitable for future integration with:

* Playwright
* Puppeteer
* Selenium
* AI test-generation pipelines
* Locator repositories

---

# 🧩 Typical QA Workflow

XPath Hunter Pro fits naturally into a test-automation lifecycle.

```text
Requirement
    │
    ▼
Create Test Scenario
    │
    ▼
Open Application
    │
    ▼
Capture UI Elements
    │
    ▼
Generate XPath + CSS
    │
    ▼
Review Locator Stability
    │
    ▼
Add Locators to Framework
    │
    ▼
Create Automated Tests
    │
    ▼
Execute Tests
    │
    ▼
Maintain Locators
```

---

# 💡 Where It Helps

### QA Engineers

Quickly discover reliable selectors without manually constructing XPath expressions.

### SDETs

Accelerate Page Object Model development.

### Automation Framework Developers

Create and validate locator repositories faster.

### Manual Test Engineers

Convert manually explored UI elements into automation-ready selectors.

### Developers

Debug DOM structure and inspect application elements.

### AI Automation Engineers

Use captured DOM information as input for future AI-based test generation and locator-healing systems.

---

# 🆚 Traditional DevTools vs XPath Hunter Pro

| Activity                    | DevTools | XPath Hunter Pro |
| --------------------------- | -------: | ---------------: |
| Inspect element             |        ✅ |                ✅ |
| Hover visualization         |  Limited |                ✅ |
| Automatic XPath             |  Limited |                ✅ |
| Multiple XPath variants     |        ❌ |                ✅ |
| CSS generation              |  Limited |                ✅ |
| Element metadata            |        ✅ |                ✅ |
| Click-to-capture workflow   |        ❌ |                ✅ |
| Locator capture history     |        ❌ |                ✅ |
| CSV export                  |        ❌ |                ✅ |
| TXT export                  |        ❌ |                ✅ |
| Dedicated locator workspace |        ❌ |                ✅ |
| Chrome extension            |        ❌ |                ✅ |

---

# 🛠️ Troubleshooting

## ChromeDriver Not Found

Install:

```bash
pip install webdriver-manager
```

Make sure Chrome is installed and accessible.

---

## Elements Are Not Captured

Verify that:

```text
⏵ Start Polling
```

is active.

The application should display the active/green capture state.

---

## Capture Stops After Navigation

For navigation performed outside the application's controls, the browser document may be replaced.

Use the application's navigation workflow so the inspection script can be re-injected.

For SPA applications, ensure the page has completed its navigation/update before capturing an element.

---

## Extension Does Not Capture Elements

Check:

1. Extension is enabled.
2. Capture mode is activated.
3. The current page allows content-script execution.
4. The page has been refreshed after installing/updating the extension.
5. Developer Console contains no JavaScript errors.

---

# 🔐 Security & Privacy

XPath Hunter Pro is designed primarily as a local browser inspection utility.

Captured locator information should be treated according to the sensitivity of the application being inspected.

Avoid exporting sensitive page content or credentials.

Do not use captured information to access systems without authorization.

---

# 🗺️ Roadmap

Future versions can evolve XPath Hunter Pro from a locator extractor into a complete **Locator Intelligence Platform**.

## Phase 1 — Locator Intelligence

* [x] XPath generation
* [x] CSS generation
* [x] Element metadata
* [x] Click capture
* [x] Hover highlighting
* [x] CSV export
* [x] TXT export

## Phase 2 — Locator Validation

* [ ] Uniqueness validation
* [ ] Locator scoring
* [ ] Stability scoring
* [ ] DOM mutation detection
* [ ] Broken locator detection
* [ ] Locator comparison

## Phase 3 — Automation Intelligence

* [ ] Playwright integration
* [ ] Selenium integration
* [ ] Cypress integration
* [ ] Puppeteer integration
* [ ] Page Object generation
* [ ] Test-step generation

## Phase 4 — AI Locator Intelligence

* [ ] AI-powered locator recommendation
* [ ] Self-healing locators
* [ ] Semantic locator generation
* [ ] DOM understanding
* [ ] Locator resilience scoring
* [ ] AI-generated Page Objects
* [ ] Natural-language element search

Example:

```text
"Find the primary login button"
             │
             ▼
       DOM Understanding
             │
             ▼
     Candidate Locators
             │
             ▼
      Stability Scoring
             │
             ▼
       Best Locator
```

---

# 🔮 Future Vision

XPath Hunter Pro can eventually become more than an XPath generator.

The long-term vision is:

```text
                 LOCATOR INTELLIGENCE PLATFORM
                              │
        ┌─────────────────────┼─────────────────────┐
        │                     │                     │
        ▼                     ▼                     ▼
   DOM Analysis         Locator Engine        AI Engine
        │                     │                     │
        ▼                     ▼                     ▼
 Element Discovery      XPath + CSS          Semantic Search
        │                     │                     │
        └─────────────────────┼─────────────────────┘
                              │
                              ▼
                    Locator Quality Score
                              │
                              ▼
                    Automation Integration
                              │
                 ┌────────────┼────────────┐
                 ▼            ▼            ▼
             Selenium     Playwright    Cypress
```

---

# 📁 Project Structure

```text
xpath-hunter-pro/
│
├── xpath_tool.py
├── requirements.txt
├── README.md
│
├── chrome_extension/
│   ├── manifest.json
│   ├── content.js
│   ├── background.js
│   ├── popup.html
│   └── popup.js
│
├── screenshots/
│   ├── desktop.png
│   ├── capture.png
│   └── extension.png
│
└── docs/
    └── architecture.md
```

---

# 🚀 Quick Start

```bash
git clone https://github.com/<your-username>/xpath-hunter-pro.git

cd xpath-hunter-pro

pip install -r requirements.txt

python xpath_tool.py
```

Then:

```text
1. Enter URL
2. Click Launch
3. Start Polling
4. Hover over an element
5. Click the element
6. Inspect XPath + CSS
7. Export
8. Use the locator in your automation framework
```

---

# ⭐ Key Benefits

**XPath Hunter Pro helps teams:**

* Reduce manual locator creation
* Discover multiple locator strategies quickly
* Understand DOM elements visually
* Generate XPath and CSS together
* Export locator information
* Accelerate Page Object development
* Support modern SPA applications
* Prepare locator data for AI-driven automation

---

# 📌 Project Status

> 🚧 **Active Development**

XPath Hunter Pro is evolving toward a broader **Locator Intelligence and AI-assisted Web Automation Platform**.

Contributions, ideas, feature requests, and improvements are welcome.

---

# 🤝 Contributing

Contributions are welcome.

```text
Fork
  ↓
Create Feature Branch
  ↓
Implement Change
  ↓
Test
  ↓
Commit
  ↓
Push
  ↓
Create Pull Request
```

When contributing, please consider:

* Keeping the code modular
* Adding tests where appropriate
* Maintaining browser compatibility
* Avoiding unnecessary dependencies
* Documenting new features

---

# 📄 License

Add your preferred open-source license here, such as:

```text
MIT License
```

---

# 👨‍💻 Author

**Harsha Vardhan Upadrasta**

QA Automation Engineer | AI Automation | Playwright | Selenium | Python | Quality Engineering

---

# ⭐ Support the Project

If XPath Hunter Pro is useful to you:

⭐ Star the repository
🍴 Fork the project
🐛 Report issues
💡 Suggest improvements
🤝 Contribute

---

## ⚡ XPath Hunter Pro

### Inspect once. Generate intelligently. Automate faster.

```text
┌─────────────────────────────────────────────────────────┐
│                                                         │
│              ⚡ XPATH HUNTER PRO                        │
│                                                         │
│       Element → XPath → CSS → Automation               │
│                                                         │
│       Discover • Inspect • Capture • Export             │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

---

<img width="864" height="1821" alt="image" src="https://github.com/user-attachments/assets/91b4173c-6ba1-49f2-b48c-5d99bef3b994" />


---
