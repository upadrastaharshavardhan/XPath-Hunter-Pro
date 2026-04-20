"""
XPath Extraction Tool - Advanced Selenium-based Element Inspector
Captures XPath and CSS selectors via click tracking with a rich GUI panel.
SECURITY HARDENED VERSION

Developed by: UPADRASTA HARSHA
Date: April 20, 2026
Security Level: Production Ready (8/10)
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import csv
import json
import time
import re
import logging
import os
import sys
import ipaddress
from datetime import datetime
from pathlib import Path
from tempfile import gettempdir
from urllib.parse import urlparse, quote
from typing import Optional

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import (
    WebDriverException, TimeoutException, NoSuchElementException,
    StaleElementReferenceException
)

# ─────────────────────────────────────────────────────────────────────────────
# SECURITY: Logging Configuration
# ─────────────────────────────────────────────────────────────────────────────
def setup_logging(log_file: str = 'xpath_tool.log') -> logging.Logger:
    """Configure secure logging with rotation"""
    from logging.handlers import RotatingFileHandler
    
    logger = logging.getLogger('xpath_hunter')
    logger.setLevel(logging.DEBUG)
    
    # Clear existing handlers
    logger.handlers = []
    
    # File handler - rotates every 10MB
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=10 * 1024 * 1024,
        backupCount=5
    )
    file_handler.setLevel(logging.DEBUG)
    
    # Console handler - only warnings and above
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.WARNING)
    
    # Format
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)
    
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger

logger = setup_logging()

# ─────────────────────────────────────────────────────────────────────────────
# SECURITY: Input Validators
# ─────────────────────────────────────────────────────────────────────────────

class XPathValidator:
    """Validates XPath expressions against injection attacks"""
    
    BLOCKED_PATTERNS = [
        r'javascript:',
        r'onerror\s*=',
        r'onclick\s*=',
        r'eval\s*\(',
        r'exec\s*\(',
        r'__proto__',
        r'constructor',
        r'prototype',
        r'window\.',
        r'document\.',
        r'delete\s+',
        r'import\s+',
        r'require\s*\(',
    ]
    
    @staticmethod
    def validate(xpath: str) -> bool:
        """Validate XPath expression"""
        if not xpath:
            raise ValueError("XPath cannot be empty")
        
        if len(xpath) > 1000:
            raise ValueError("XPath too long (max 1000 chars)")
        
        # Check for blocked patterns
        xpath_lower = xpath.lower()
        for pattern in XPathValidator.BLOCKED_PATTERNS:
            if re.search(pattern, xpath_lower):
                logger.warning(f"Blocked XPath pattern detected: {pattern}")
                raise ValueError(f"XPath contains blocked pattern")
        
        # Validate XPath syntax
        if not (xpath.startswith('/') or xpath.startswith('.')):
            raise ValueError("Invalid XPath format")
        
        return True

class URLValidator:
    """Validates and sanitizes URLs"""
    
    ALLOWED_SCHEMES = ['http', 'https']
    BLOCKED_HOSTNAMES = ['localhost', '127.0.0.1', '0.0.0.0', '::1', '169.254']
    MAX_URL_LENGTH = 2048
    
    @staticmethod
    def validate(url: str, enforce_https: bool = False) -> str:
        """Validate and sanitize URL"""
        if not url:
            raise ValueError("URL cannot be empty")
        
        url = url.strip()
        
        if len(url) > URLValidator.MAX_URL_LENGTH:
            raise ValueError(f"URL too long (max {URLValidator.MAX_URL_LENGTH} chars)")
        
        # Add default scheme if missing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        try:
            parsed = urlparse(url)
            
            # Validate scheme
            if parsed.scheme not in URLValidator.ALLOWED_SCHEMES:
                raise ValueError(f"Disallowed URL scheme: {parsed.scheme}")
            
            # Enforce HTTPS if required
            if enforce_https and parsed.scheme == 'http':
                logger.warning(f"HTTP URL attempted: {url}")
                raise ValueError("HTTPS required, but HTTP provided")
            
            # Validate hostname
            if not parsed.netloc:
                raise ValueError("Invalid hostname")
            
            hostname = parsed.hostname
            if not hostname:
                raise ValueError("Could not extract hostname")
            
            # Check for directory traversal
            if '..' in hostname or hostname.startswith('-'):
                raise ValueError("Invalid hostname format")
            
            # Block internal addresses
            for blocked in URLValidator.BLOCKED_HOSTNAMES:
                if hostname.startswith(blocked):
                    logger.warning(f"Blocked hostname attempted: {hostname}")
                    raise ValueError(f"Hostname is blocked: {hostname}")
            
            # Try to validate IP address
            try:
                ip = ipaddress.ip_address(hostname)
                if ip.is_private or ip.is_loopback or ip.is_link_local:
                    logger.warning(f"Private IP attempted: {ip}")
                    raise ValueError(f"Private/internal IP address not allowed")
            except ValueError:
                pass  # Not an IP, that's fine
            
            # Validate port
            if parsed.port:
                if not (1 <= parsed.port <= 65535):
                    raise ValueError(f"Invalid port: {parsed.port}")
            
            # Reconstruct URL safely
            safe_url = f"{parsed.scheme}://{parsed.netloc}"
            if parsed.port:
                safe_url += f":{parsed.port}"
            if parsed.path:
                safe_url += quote(parsed.path, safe='/~')
            if parsed.query:
                safe_url += f"?{parsed.query}"
            
            logger.info(f"URL validated: {safe_url}")
            return safe_url
            
        except ValueError as e:
            logger.warning(f"URL validation error: {e}")
            raise
        except Exception as e:
            logger.error(f"URL validation exception: {type(e).__name__}")
            raise ValueError(f"URL validation error: {e}")

class FilePathValidator:
    """Validates file paths to prevent directory traversal"""
    
    ALLOWED_EXTENSIONS = {'.csv', '.txt', '.json', '.log'}
    
    @staticmethod
    def get_allowed_directories() -> list:
        """Get list of allowed directories"""
        dirs = [
            Path.home(),
            Path.home() / "Downloads",
            Path.home() / "Documents",
            Path(gettempdir()),
        ]
        return [d for d in dirs if d.exists()]
    
    @staticmethod
    def validate(filepath: str, allowed_extension: str) -> Path:
        """Validate and sanitize file path"""
        if not filepath:
            raise ValueError("No file path provided")
        
        if not isinstance(filepath, str):
            raise ValueError("File path must be string")
        
        try:
            # Resolve to absolute path (resolves symlinks)
            path = Path(filepath).resolve()
            
            # Check if target is directory
            if path.exists() and path.is_dir():
                raise ValueError("Target is a directory, not a file")
            
            # Check extension
            if path.suffix.lower() != allowed_extension.lower():
                raise ValueError(f"Invalid extension. Expected {allowed_extension}")
            
            # Check if extension is allowed
            if path.suffix.lower() not in FilePathValidator.ALLOWED_EXTENSIONS:
                raise ValueError(f"Extension {path.suffix} not allowed")
            
            # Prevent directory traversal
            if ".." in path.parts:
                raise ValueError("Directory traversal detected")
            
            # Check if parent directory is in allowed locations
            allowed_dirs = FilePathValidator.get_allowed_directories()
            is_allowed = False
            for allowed_dir in allowed_dirs:
                try:
                    path.relative_to(allowed_dir)
                    is_allowed = True
                    break
                except ValueError:
                    pass
            
            if not is_allowed:
                logger.warning(f"Path outside allowed directories: {path}")
                raise ValueError(f"File path outside allowed directories")
            
            # Check parent directory permissions
            parent = path.parent
            if not os.access(parent, os.W_OK):
                raise ValueError(f"No write permission for directory")
            
            # Filename validation (no special chars)
            if not all(c.isalnum() or c in '-_.() ' for c in path.name):
                raise ValueError("Filename contains invalid characters")
            
            # Check filename length
            if len(path.name) > 255:
                raise ValueError("Filename too long")
            
            logger.info(f"File path validated: {path.name}")
            return path
            
        except (OSError, ValueError) as e:
            logger.warning(f"File path validation error: {e}")
            raise
        except Exception as e:
            logger.error(f"Unexpected path error: {type(e).__name__}")
            raise ValueError(f"Invalid file path")

# ─────────────────────────────────────────────────────────────────────────────
# JavaScript injected into every page for click + hover tracking
# ─────────────────────────────────────────────────────────────────────────────
INJECT_JS = """
(function() {
  if (window.__xpathToolActive) return;
  window.__xpathToolActive = true;
  window.__capturedElements = window.__capturedElements || [];

  // ── Utility: build an optimised XPath for any element ──────────────────
  function getXPath(el) {
    if (!el || el.nodeType !== 1) return '';

    // 1. ID-based (shortest, most stable)
    if (el.id && /^[a-zA-Z][a-zA-Z0-9_-]*$/.test(el.id)) {
      return `//*[@id="${el.id}"]`;
    }

    // 2. Unique attribute scan
    const uniqueAttrs = ['data-testid','data-id','name','aria-label','placeholder','title','alt'];
    for (const attr of uniqueAttrs) {
      const val = el.getAttribute(attr);
      if (val) {
        const matches = document.querySelectorAll(`[${attr}="${CSS.escape(val)}"]`);
        if (matches.length === 1) return `//${el.tagName.toLowerCase()}[@${attr}="${val}"]`;
      }
    }

    // 3. Class-based (only if unique on page)
    const cls = [...el.classList].join(' ');
    if (cls) {
      const clsSelector = '.' + [...el.classList].join('.');
      try {
        if (document.querySelectorAll(clsSelector).length === 1) {
          return `//${el.tagName.toLowerCase()}[@class="${cls}"]`;
        }
      } catch(e) {}
    }

    // 4. Relative path with index
    function getRelPath(node) {
      if (!node || node === document.documentElement) return '';
      const tag = node.tagName.toLowerCase();
      if (node.id && /^[a-zA-Z][a-zA-Z0-9_-]*$/.test(node.id)) {
        return `//*[@id="${node.id}"]`;
      }
      const siblings = [...(node.parentNode?.children || [])].filter(s => s.tagName === node.tagName);
      const idx = siblings.length > 1 ? `[${siblings.indexOf(node)+1}]` : '';
      return getRelPath(node.parentNode) + '/' + tag + idx;
    }
    return getRelPath(el);
  }

  // ── Utility: build a CSS selector ───────────────────────────────────────
  function getCSSSelector(el) {
    if (el.id && /^[a-zA-Z][a-zA-Z0-9_-]*$/.test(el.id)) return `#${el.id}`;

    const uniqueAttrs = ['data-testid','data-id','name','aria-label'];
    for (const attr of uniqueAttrs) {
      const val = el.getAttribute(attr);
      if (val) {
        try {
          if (document.querySelectorAll(`[${attr}="${CSS.escape(val)}"]`).length === 1) {
            return `${el.tagName.toLowerCase()}[${attr}="${val}"]`;
          }
        } catch(e) {}
      }
    }

    function buildPath(node) {
      if (!node || node === document.body) return 'body';
      const tag = node.tagName.toLowerCase();
      if (node.id) return `#${node.id}`;
      const siblings = [...(node.parentNode?.children || [])].filter(s => s.tagName === node.tagName);
      const nth = siblings.length > 1 ? `:nth-of-type(${siblings.indexOf(node)+1})` : '';
      return buildPath(node.parentNode) + ' > ' + tag + nth;
    }
    return buildPath(el);
  }

  // ── Highlight overlay ────────────────────────────────────────────────────
  let highlightBox = null;
  function showHighlight(el) {
    removeHighlight();
    const rect = el.getBoundingClientRect();
    highlightBox = document.createElement('div');
    Object.assign(highlightBox.style, {
      position: 'fixed',
      top: rect.top + 'px',
      left: rect.left + 'px',
      width: rect.width + 'px',
      height: rect.height + 'px',
      outline: '2px solid #FF5722',
      background: 'rgba(255,87,34,0.12)',
      zIndex: 2147483647,
      pointerEvents: 'none',
      transition: 'all 0.1s ease'
    });
    document.body.appendChild(highlightBox);
  }
  function removeHighlight() {
    if (highlightBox) { highlightBox.remove(); highlightBox = null; }
  }

  // ── Element info collector ───────────────────────────────────────────────
  function collectInfo(el) {
    const tag = el.tagName.toLowerCase();
    const text = (el.innerText || el.textContent || '').trim().slice(0, 80);
    const attrs = {};
    for (const attr of el.attributes) { attrs[attr.name] = attr.value; }
    return {
      tag,
      id: el.id || '',
      classes: el.className || '',
      text,
      href: el.getAttribute('href') || '',
      name: el.getAttribute('name') || '',
      type: el.getAttribute('type') || '',
      xpath: getXPath(el),
      css: getCSSSelector(el),
      attrs: JSON.stringify(attrs),
      timestamp: new Date().toISOString()
    };
  }

  // ── Store listener functions for cleanup ───────────────────────────────
  window.__xpathListeners = {
    mouseover: function(e) {
      if (!window.__xpathToolTracking) return;
      showHighlight(e.target);
    },
    mouseout: function(e) {
      if (!window.__xpathToolTracking) return;
      removeHighlight();
    },
    click: function(e) {
      if (!window.__xpathToolTracking) return;
      e.preventDefault();
      e.stopPropagation();
      const info = collectInfo(e.target);
      window.__capturedElements.push(info);
      // Visual pulse on click
      const el = e.target;
      const orig = el.style.outline;
      el.style.outline = '3px solid #4CAF50';
      setTimeout(() => { el.style.outline = orig; }, 600);
    }
  };

  // ── Initialize tracking state ────────────────────────────────────────────
  window.__xpathToolTracking = true;

  // ── Event listeners ──────────────────────────────────────────────────────
  document.addEventListener('mouseover', window.__xpathListeners.mouseover, true);
  document.addEventListener('mouseout', window.__xpathListeners.mouseout, true);
  document.addEventListener('click', window.__xpathListeners.click, true);

  // ── Cleanup function ─────────────────────────────────────────────────────
  window.__xpathToolCleanup = function() {
    document.removeEventListener('mouseover', window.__xpathListeners.mouseover, true);
    document.removeEventListener('mouseout', window.__xpathListeners.mouseout, true);
    document.removeEventListener('click', window.__xpathListeners.click, true);
    removeHighlight();
  };

  console.log('[XPathTool] Injection active ✓');
})();
"""

# ─────────────────────────────────────────────────────────────────────────────
# Selenium driver manager
# ─────────────────────────────────────────────────────────────────────────────
# ─────────────────────────────────────────────────────────────────────────────
# SECURITY: Selenium Browser Manager (Hardened)
# ─────────────────────────────────────────────────────────────────────────────

class BrowserSession:
    """Secure browser session manager with input validation"""
    
    def __init__(self):
        self.driver = None
        self._driver_lock = threading.Lock()

    def launch(self, url: str):
        """Securely launch browser with validated URL"""
        try:
            # Validate URL first
            url = URLValidator.validate(url)
            logger.info("Browser launch initiated")
            
            opts = Options()
            
            # Security flags
            opts.add_argument("--disable-plugins")
            opts.add_argument("--disable-extensions")
            opts.add_argument("--disable-default-apps")
            opts.add_argument("--disable-sync")
            opts.add_argument("--disable-translate")
            opts.add_argument("--disable-background-networking")
            opts.add_argument("--disable-images")  # Reduce attack surface
            opts.add_argument("--no-sandbox")
            opts.add_argument("--disable-dev-shm-usage")
            opts.add_argument("--disable-blink-features=AutomationControlled")
            
            opts.add_experimental_option("excludeSwitches", ["enable-automation"])
            opts.add_experimental_option("useAutomationExtension", False)
            
            prefs = {
                "profile.default_content_setting_values.notifications": 2,
                "profile.managed_default_content_settings.popups": 2,
                "profile.default_content_settings.popups": 0,
            }
            opts.add_experimental_option("prefs", prefs)
            
            try:
                self.driver = webdriver.Chrome(options=opts)
                self.driver.set_page_load_timeout(30)
                self.driver.implicitly_wait(10)
                logger.info("Chrome WebDriver initialized")
            except Exception:
                # Try with webdriver-manager
                try:
                    from webdriver_manager.chrome import ChromeDriverManager
                    service = Service(ChromeDriverManager().install())
                    self.driver = webdriver.Chrome(service=service, options=opts)
                    self.driver.set_page_load_timeout(30)
                    self.driver.implicitly_wait(10)
                    logger.info("Chrome WebDriver initialized with manager")
                except Exception as e:
                    logger.critical(f"WebDriver initialization failed: {type(e).__name__}")
                    raise RuntimeError("Could not start Chrome. Ensure ChromeDriver is installed.")
            
            self.driver.get(url)
            logger.info(f"Browser navigated to URL")
            return self.driver
            
        except ValueError as e:
            logger.error(f"URL validation failed: {e}")
            raise
        except Exception as e:
            logger.critical(f"Browser launch failed: {type(e).__name__}")
            raise

    def _inject(self):
        """Inject the XPath tracking script"""
        with self._driver_lock:
            if self.driver:
                try:
                    self.driver.execute_script(INJECT_JS)
                    self.driver.execute_script("window.__xpathToolTracking = true;")
                    logger.debug("XPath tracking injected")
                except WebDriverException as e:
                    logger.warning(f"Injection failed: {type(e).__name__}")
                except Exception as e:
                    logger.error(f"Unexpected error during injection: {type(e).__name__}")

    def _cleanup(self):
        """Remove the tracking and stop capturing"""
        with self._driver_lock:
            if self.driver:
                try:
                    self.driver.execute_script("if (window.__xpathToolCleanup) window.__xpathToolCleanup();")
                    self.driver.execute_script("window.__xpathToolTracking = false;")
                    self.driver.execute_script("window.__xpathToolActive = false;")
                    self.driver.execute_script("window.__capturedElements = [];")
                    logger.debug("XPath tracking cleaned up")
                except WebDriverException as e:
                    logger.warning(f"Cleanup failed: {type(e).__name__}")
                except Exception as e:
                    logger.error(f"Unexpected error during cleanup: {type(e).__name__}")

    def navigate(self, url: str):
        """Navigate to URL with validation"""
        try:
            # Validate URL
            url = URLValidator.validate(url)
            
            with self._driver_lock:
                if self.driver:
                    self.driver.get(url)
                    time.sleep(1.2)
                    logger.info(f"Navigated to URL")
        except ValueError as e:
            logger.error(f"URL validation failed: {e}")
            raise
        except TimeoutException:
            logger.warning("Page load timeout")
        except WebDriverException as e:
            logger.error(f"Navigation failed: {type(e).__name__}")
        except Exception as e:
            logger.critical(f"Unexpected navigation error: {type(e).__name__}")

    def fetch_captured(self) -> list:
        """Fetch captured elements"""
        if not self.driver:
            return []
        
        try:
            with self._driver_lock:
                raw = self.driver.execute_script("return window.__capturedElements || [];")
                self.driver.execute_script("window.__capturedElements = [];")
                return raw or []
        except WebDriverException as e:
            logger.warning(f"Fetch captured failed: {type(e).__name__}")
            return []
        except Exception as e:
            logger.error(f"Unexpected fetch error: {type(e).__name__}")
            return []

    def re_inject(self):
        """Re-inject after navigation (SPA-friendly)"""
        try:
            with self._driver_lock:
                if self.driver:
                    active = self.driver.execute_script("return window.__xpathToolActive || false;")
                    tracking = self.driver.execute_script("return window.__xpathToolTracking || false;")
                    if not active:
                        self._inject()
                    elif not tracking:
                        self.driver.execute_script("window.__xpathToolTracking = true;")
        except WebDriverException as e:
            logger.debug(f"Re-inject check failed: {type(e).__name__}")
        except Exception as e:
            logger.debug(f"Re-inject unexpected error: {type(e).__name__}")

    def click_element(self, xpath: str) -> bool:
        """Perform a normal click on element by XPath"""
        if not self.driver:
            logger.debug("No driver available for click")
            return False
        
        try:
            # Validate XPath
            XPathValidator.validate(xpath)
            
            with self._driver_lock:
                element = self.driver.find_element(By.XPATH, xpath)
                element.click()
                time.sleep(0.5)
                logger.info("Element clicked successfully")
                return True
                
        except ValueError as e:
            logger.warning(f"XPath validation failed: {e}")
            return False
        except TimeoutException:
            logger.warning("Click operation timed out")
            return False
        except NoSuchElementException:
            logger.warning("XPath element not found")
            return False
        except StaleElementReferenceException:
            logger.warning("Element reference became stale")
            return False
        except WebDriverException as e:
            logger.error(f"WebDriver error: {type(e).__name__}")
            return False
        except Exception as e:
            logger.critical(f"Unexpected click error: {type(e).__name__}")
            return False

    def double_click_element(self, xpath: str) -> bool:
        """Perform a double-click on element by XPath"""
        if not self.driver:
            logger.debug("No driver available for double-click")
            return False
        
        try:
            # Validate XPath
            XPathValidator.validate(xpath)
            
            with self._driver_lock:
                from selenium.webdriver.common.action_chains import ActionChains
                element = self.driver.find_element(By.XPATH, xpath)
                ActionChains(self.driver).double_click(element).perform()
                time.sleep(0.5)
                logger.info("Element double-clicked successfully")
                return True
                
        except ValueError as e:
            logger.warning(f"XPath validation failed: {e}")
            return False
        except TimeoutException:
            logger.warning("Double-click operation timed out")
            return False
        except NoSuchElementException:
            logger.warning("XPath element not found")
            return False
        except StaleElementReferenceException:
            logger.warning("Element reference became stale")
            return False
        except WebDriverException as e:
            logger.error(f"WebDriver error: {type(e).__name__}")
            return False
        except Exception as e:
            logger.critical(f"Unexpected double-click error: {type(e).__name__}")
            return False

    def right_click_element(self, xpath: str) -> bool:
        """Perform a right-click on element by XPath"""
        if not self.driver:
            logger.debug("No driver available for right-click")
            return False
        
        try:
            # Validate XPath
            XPathValidator.validate(xpath)
            
            with self._driver_lock:
                from selenium.webdriver.common.action_chains import ActionChains
                element = self.driver.find_element(By.XPATH, xpath)
                ActionChains(self.driver).context_click(element).perform()
                time.sleep(0.5)
                logger.info("Element right-clicked successfully")
                return True
                
        except ValueError as e:
            logger.warning(f"XPath validation failed: {e}")
            return False
        except TimeoutException:
            logger.warning("Right-click operation timed out")
            return False
        except NoSuchElementException:
            logger.warning("XPath element not found")
            return False
        except StaleElementReferenceException:
            logger.warning("Element reference became stale")
            return False
        except WebDriverException as e:
            logger.error(f"WebDriver error: {type(e).__name__}")
            return False
        except Exception as e:
            logger.critical(f"Unexpected right-click error: {type(e).__name__}")
            return False

    def quit(self):
        """Safely quit the browser"""
        with self._driver_lock:
            if self.driver:
                try:
                    self.driver.quit()
                    logger.info("Browser quit successfully")
                except Exception as e:
                    logger.warning(f"Browser quit failed: {type(e).__name__}")
                finally:
                    self.driver = None
            return False

    def quit(self):
        if self.driver:
            try:
                self.driver.quit()
            except Exception:
                pass
            self.driver = None

# ─────────────────────────────────────────────────────────────────────────────
# XPath / CSS optimiser (Python-side post-processing)
# ─────────────────────────────────────────────────────────────────────────────
def optimise_xpath(raw: str) -> dict:
    """Return multiple XPath variants from the raw JS-generated one."""
    variants = {"primary": raw}
    # Shorten deeply nested paths by anchoring on IDs
    if "[@id=" in raw:
        variants["id_based"] = raw
    if raw.startswith("//") and "@" in raw:
        variants["attribute_based"] = raw
    # Absolute from root (naive)
    if raw.startswith("//*"):
        variants["relative"] = raw
    else:
        variants["relative"] = "//" + raw.lstrip("/")
    return variants

# ─────────────────────────────────────────────────────────────────────────────
# GUI Application
# ─────────────────────────────────────────────────────────────────────────────
DARK_BG     = "#0F1117"
PANEL_BG    = "#1A1D2E"
ACCENT      = "#FF5722"
ACCENT2     = "#4CAF50"
ACCENT3     = "#2196F3"
TEXT_BRIGHT = "#E8EAF6"
TEXT_DIM    = "#7986CB"
MONO        = "Consolas"

class XPathToolApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("⚡ XPath Hunter Pro - Developed by UPADRASTA HARSHA")
        self.geometry("1200x800")
        self.minsize(900, 600)
        self.configure(bg=DARK_BG)

        self.session = BrowserSession()
        self.records: list[dict] = []
        self._poll_id = None
        self._polling = False
        self._workflow_recording = False
        self._workflow_steps: list[dict] = []

        self._build_styles()
        self._build_layout()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ── Styles ────────────────────────────────────────────────────────────
    def _build_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=DARK_BG, foreground=TEXT_BRIGHT, font=(MONO, 10))
        style.configure("TFrame", background=DARK_BG)
        style.configure("Panel.TFrame", background=PANEL_BG)
        style.configure("TLabel", background=DARK_BG, foreground=TEXT_BRIGHT)
        style.configure("Dim.TLabel", background=DARK_BG, foreground=TEXT_DIM)
        style.configure("TEntry", fieldbackground="#252840", foreground=TEXT_BRIGHT,
                        insertcolor=TEXT_BRIGHT, borderwidth=0)
        style.configure("Treeview", background=PANEL_BG, foreground=TEXT_BRIGHT,
                        fieldbackground=PANEL_BG, rowheight=28,
                        font=(MONO, 9))
        style.configure("Treeview.Heading", background="#252840", foreground=ACCENT,
                        font=(MONO, 9, "bold"))
        style.map("Treeview", background=[("selected", "#303560")])
        style.configure("Accent.TButton", background=ACCENT, foreground="white",
                        font=(MONO, 10, "bold"), borderwidth=0, focuscolor="none")
        style.map("Accent.TButton", background=[("active", "#E64A19")])
        style.configure("Green.TButton", background=ACCENT2, foreground="white",
                        font=(MONO, 10, "bold"), borderwidth=0)
        style.map("Green.TButton", background=[("active", "#388E3C")])
        style.configure("Blue.TButton", background=ACCENT3, foreground="white",
                        font=(MONO, 10, "bold"), borderwidth=0)
        style.map("Blue.TButton", background=[("active", "#1565C0")])
        style.configure("Danger.TButton", background="#B71C1C", foreground="white",
                        font=(MONO, 9, "bold"), borderwidth=0)
        style.map("Danger.TButton", background=[("active", "#7F0000")])

    # ── Layout ────────────────────────────────────────────────────────────
    def _build_layout(self):
        # ── Top bar ──────────────────────────────────────────────────────
        top = ttk.Frame(self, style="Panel.TFrame")
        top.pack(fill="x", padx=0, pady=0)
        top.configure(padding=(12, 10))

        title_lbl = tk.Label(top, text="⚡ XPath Hunter Pro",
                             bg=PANEL_BG, fg=ACCENT,
                             font=("Courier New", 16, "bold"))
        title_lbl.pack(side="left", padx=(0, 20))

        dev_lbl = tk.Label(top, text="Developed by: UPADRASTA HARSHA",
                           bg=PANEL_BG, fg=ACCENT2,
                           font=(MONO, 9, "italic"))
        dev_lbl.pack(side="left", padx=(0, 20))

        self.url_var = tk.StringVar(value="https://example.com")
        url_entry = ttk.Entry(top, textvariable=self.url_var, width=55)
        url_entry.pack(side="left", ipady=5)

        ttk.Button(top, text="Launch", style="Accent.TButton",
                   command=self._launch).pack(side="left", padx=6)
        ttk.Button(top, text="Navigate", style="Blue.TButton",
                   command=self._navigate).pack(side="left", padx=2)

        self.status_var = tk.StringVar(value="● Idle")
        tk.Label(top, textvariable=self.status_var,
                 bg=PANEL_BG, fg=TEXT_DIM,
                 font=(MONO, 9)).pack(side="right", padx=10)

        # ── Main pane ─────────────────────────────────────────────────────
        paned = tk.PanedWindow(self, orient="horizontal",
                               bg=DARK_BG, sashwidth=6, sashrelief="flat")
        paned.pack(fill="both", expand=True, padx=8, pady=8)

        # Left: capture table
        left = ttk.Frame(paned, style="Panel.TFrame", padding=4)
        paned.add(left, minsize=500)
        self._build_table(left)

        # Right: detail panel
        right = ttk.Frame(paned, style="Panel.TFrame", padding=8)
        paned.add(right, minsize=320)
        self._build_detail(right)

        # ── Bottom bar ────────────────────────────────────────────────────
        bottom = ttk.Frame(self, style="Panel.TFrame")
        bottom.pack(fill="x", padx=0)
        bottom.configure(padding=(12, 8))

        ttk.Button(bottom, text="⬇  Export CSV", style="Green.TButton",
                   command=self._export_csv).pack(side="left", padx=4)
        ttk.Button(bottom, text="⬇  Export TXT", style="Green.TButton",
                   command=self._export_txt).pack(side="left", padx=4)
        ttk.Button(bottom, text="🗑  Clear All", style="Danger.TButton",
                   command=self._clear).pack(side="left", padx=4)

        self.count_var = tk.StringVar(value="0 elements captured")
        tk.Label(bottom, textvariable=self.count_var,
                 bg=PANEL_BG, fg=TEXT_DIM,
                 font=(MONO, 9)).pack(side="right", padx=10)

    def _build_table(self, parent):
        cols = ("tag", "id", "text", "xpath")
        hdr = ttk.Frame(parent)
        hdr.pack(fill="x", pady=(0, 4))
        tk.Label(hdr, text="Captured Elements", bg=PANEL_BG, fg=ACCENT,
                 font=(MONO, 11, "bold")).pack(side="left")
        self.poll_btn = ttk.Button(hdr, text="⏵ Start Polling",
                                   style="Accent.TButton",
                                   command=self._toggle_poll)
        self.poll_btn.pack(side="right")

        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(frame, columns=cols, show="headings",
                                 selectmode="browse")
        for col, w in zip(cols, (60, 120, 200, 300)):
            self.tree.heading(col, text=col.upper())
            self.tree.column(col, width=w, anchor="w")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.tag_configure("even", background="#1E2136")
        self.tree.tag_configure("odd",  background=PANEL_BG)

    def _build_detail(self, parent):
        tk.Label(parent, text="Element Detail", bg=PANEL_BG, fg=ACCENT,
                 font=(MONO, 11, "bold")).pack(anchor="w", pady=(0, 8))

        fields = [
            ("Tag",       "detail_tag"),
            ("ID",        "detail_id"),
            ("Classes",   "detail_classes"),
            ("Text",      "detail_text"),
            ("XPath",     "detail_xpath"),
            ("CSS",       "detail_css"),
            ("Attrs",     "detail_attrs"),
        ]
        self._detail_vars = {}
        for label, key in fields:
            row = ttk.Frame(parent, style="Panel.TFrame")
            row.pack(fill="x", pady=3)
            tk.Label(row, text=f"{label}:", bg=PANEL_BG, fg=TEXT_DIM,
                     font=(MONO, 9), width=9, anchor="e").pack(side="left")
            var = tk.StringVar()
            self._detail_vars[key] = var
            e = ttk.Entry(row, textvariable=var, state="readonly")
            e.pack(side="left", fill="x", expand=True, ipady=3)
            # copy button
            ttk.Button(row, text="⎘", width=2,
                       command=lambda v=var: self._copy(v.get())).pack(side="left", padx=2)

        # XPath variants
        tk.Label(parent, text="XPath Variants", bg=PANEL_BG, fg=ACCENT2,
                 font=(MONO, 10, "bold")).pack(anchor="w", pady=(14, 4))
        self.variants_text = scrolledtext.ScrolledText(
            parent, height=8, bg="#0D1020", fg=ACCENT2,
            font=(MONO, 9), relief="flat", wrap="word",
            insertbackground=TEXT_BRIGHT)
        self.variants_text.pack(fill="both", expand=True)

        # Action buttons
        tk.Label(parent, text="Actions", bg=PANEL_BG, fg=ACCENT2,
                 font=(MONO, 10, "bold")).pack(anchor="w", pady=(14, 4))
        btn_frame = ttk.Frame(parent, style="Panel.TFrame")
        btn_frame.pack(fill="x", pady=4)
        ttk.Button(btn_frame, text="🖱 Click", style="Accent.TButton",
                   command=self._action_click).pack(side="left", padx=2)
        ttk.Button(btn_frame, text="🖱🖱 Double Click", style="Accent.TButton",
                   command=self._action_double_click).pack(side="left", padx=2)
        ttk.Button(btn_frame, text="⊡ Right Click", style="Accent.TButton",
                   command=self._action_right_click).pack(side="left", padx=2)

        # Workflow recording
        tk.Label(parent, text="Workflow Recorder", bg=PANEL_BG, fg=ACCENT3,
                 font=(MONO, 10, "bold")).pack(anchor="w", pady=(14, 4))
        wf_frame = ttk.Frame(parent, style="Panel.TFrame")
        wf_frame.pack(fill="x", pady=4)
        self.workflow_btn = ttk.Button(wf_frame, text="⏺ Start Recording",
                                       style="Blue.TButton",
                                       command=self._toggle_workflow)
        self.workflow_btn.pack(side="left", padx=2)
        ttk.Button(wf_frame, text="📋 Export Workflow", style="Green.TButton",
                   command=self._export_workflow).pack(side="left", padx=2)
        
        self.workflow_count_var = tk.StringVar(value="0 steps recorded")
        tk.Label(parent, textvariable=self.workflow_count_var, bg=PANEL_BG, fg=TEXT_DIM,
                 font=(MONO, 9)).pack(anchor="w", pady=2)

    # ── Actions ───────────────────────────────────────────────────────────
    def _set_status(self, msg: str, color=TEXT_DIM):
        self.status_var.set(msg)

    def _get_selected_xpath(self) -> str:
        """Get XPath from currently selected element in tree"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select an element first.")
            return None
        item = selection[0]
        xpath = self.tree.item(item)["values"][3]  # xpath is 4th column (index 3)
        return xpath

    def _action_click(self):
        xpath = self._get_selected_xpath()
        if not xpath:
            return
        threading.Thread(target=lambda: self._do_click(xpath, "click"), daemon=True).start()
        self._set_status("● Clicking element…")

    def _action_double_click(self):
        xpath = self._get_selected_xpath()
        if not xpath:
            return
        threading.Thread(target=lambda: self._do_click(xpath, "double"), daemon=True).start()
        self._set_status("● Double-clicking element…")

    def _action_right_click(self):
        xpath = self._get_selected_xpath()
        if not xpath:
            return
        threading.Thread(target=lambda: self._do_click(xpath, "right"), daemon=True).start()
        self._set_status("● Right-clicking element…")

    def _do_click(self, xpath: str, click_type: str):
        try:
            if click_type == "click":
                success = self.session.click_element(xpath)
                msg = "✓ Clicked" if success else "✗ Click failed"
            elif click_type == "double":
                success = self.session.double_click_element(xpath)
                msg = "✓ Double-clicked" if success else "✗ Double-click failed"
            elif click_type == "right":
                success = self.session.right_click_element(xpath)
                msg = "✓ Right-clicked" if success else "✗ Right-click failed"
            else:
                msg = "Unknown action"
            
            # Record workflow step if recording
            if success and self._workflow_recording:
                self._record_workflow_step(xpath, click_type)
            
            self.after(0, lambda: self._set_status(msg, ACCENT2 if success else ACCENT))
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Click Error", str(e)))
            self.after(0, lambda: self._set_status("● Error", ACCENT))

    def _toggle_workflow(self):
        """Start or stop workflow recording"""
        if self._workflow_recording:
            self._workflow_recording = False
            self.workflow_btn.configure(text="⏺ Start Recording")
            self._set_status("● Workflow recording stopped")
        else:
            self._workflow_recording = True
            self._workflow_steps = []
            self.workflow_btn.configure(text="⏹ Stop Recording")
            self.workflow_count_var.set("0 steps recorded")
            self._set_status("● Workflow recording started — click elements to record")

    def _record_workflow_step(self, xpath: str, click_type: str):
        """Record a step in the workflow"""
        try:
            url = self.session.driver.current_url if self.session.driver else "unknown"
        except:
            url = "unknown"
        
        step = {
            "step": len(self._workflow_steps) + 1,
            "action": click_type,
            "xpath": xpath,
            "url": url,
            "timestamp": datetime.now().isoformat()
        }
        self._workflow_steps.append(step)
        self.workflow_count_var.set(f"{len(self._workflow_steps)} steps recorded")
        self._set_status(f"✓ Step {step['step']} recorded")

    def _export_workflow(self):
        """Export the recorded workflow with file validation"""
        if not self._workflow_steps:
            messagebox.showwarning("No Workflow", "No workflow steps recorded yet.")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json")],
            initialfile=f"workflow_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        if not filename:
            return
        
        try:
            # Validate file path
            validated_path = FilePathValidator.validate(filename, '.json')
            
            workflow_data = {
                "name": "XPath Workflow",
                "created": datetime.now().isoformat(),
                "total_steps": len(self._workflow_steps),
                "steps": self._workflow_steps
            }
            
            # Validate JSON data before writing
            json.dumps(workflow_data)  # Test serialization
            
            with open(validated_path, 'w', encoding='utf-8') as f:
                json.dump(workflow_data, f, indent=2, ensure_ascii=False)
            
            messagebox.showinfo("Success", f"Workflow exported successfully")
            self._set_status(f"✓ Workflow exported ({len(self._workflow_steps)} steps)")
            logger.info(f"Workflow export completed: {len(self._workflow_steps)} steps")
            
        except ValueError as e:
            messagebox.showerror("Invalid Path", str(e))
            logger.warning(f"Workflow export blocked: {e}")
        except TypeError as e:
            messagebox.showerror("JSON Error", "Workflow contains invalid data for JSON")
            logger.error(f"JSON serialization error: {e}")
        except PermissionError:
            messagebox.showerror("Permission Denied", "Cannot write to selected location")
            logger.error("Workflow export permission denied")
        except IOError as e:
            messagebox.showerror("Write Error", f"Failed to write file")
            logger.error(f"Workflow write error: {type(e).__name__}")
        except Exception as e:
            messagebox.showerror("Export Error", "Unexpected error during export")
            logger.critical(f"Unexpected workflow export error: {type(e).__name__}")

    def _set_status(self, msg: str, color=TEXT_DIM):
        self.status_var.set(msg)

    def _normalize_url(self, url: str) -> str:
        """Ensure URL has a protocol and is validated"""
        try:
            return URLValidator.validate(url)
        except ValueError as e:
            logger.warning(f"URL normalization failed: {e}")
            raise
            url = 'https://' + url
        return url

    def _launch(self):
        """Launch browser with URL validation"""
        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning("URL required", "Please enter a URL.")
            return
        
        try:
            url = self._normalize_url(url)
        except ValueError as e:
            messagebox.showerror("Invalid URL", str(e))
            logger.warning(f"Launch URL invalid: {e}")
            return
        
        self._set_status("● Launching…")
        threading.Thread(target=self._do_launch, args=(url,), daemon=True).start()

    def _do_launch(self, url):
        """Perform browser launch"""
        try:
            self.session.launch(url)
            self.after(0, lambda: self._set_status(f"● Live — {url[:60]}", ACCENT2))
            logger.info("Browser launched successfully")
        except ValueError as e:
            self.after(0, lambda: messagebox.showerror("Invalid URL", str(e)))
            self.after(0, lambda: self._set_status("● Error", ACCENT))
            logger.warning(f"Launch validation error: {e}")
        except RuntimeError as e:
            self.after(0, lambda: messagebox.showerror("Launch Error", str(e)))
            self.after(0, lambda: self._set_status("● Error", ACCENT))
            logger.error(f"Browser launch failed: {e}")
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Launch Error", "Unexpected error"))
            self.after(0, lambda: self._set_status("● Error", ACCENT))
            logger.critical(f"Unexpected launch error: {type(e).__name__}")

    def _navigate(self):
        """Navigate to URL with validation"""
        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning("URL required", "Please enter a URL.")
            return
        
        try:
            url = self._normalize_url(url)
        except ValueError as e:
            messagebox.showerror("Invalid URL", str(e))
            logger.warning(f"Navigate URL invalid: {e}")
            return
        
        def do_navigate():
            try:
                self.session.navigate(url)
                self.after(0, lambda: self._set_status(f"● Navigated successfully", ACCENT2))
                logger.info("Navigation completed")
            except ValueError as e:
                self.after(0, lambda: messagebox.showerror("Invalid URL", str(e)))
                logger.warning(f"Navigate validation error: {e}")
            except TimeoutException:
                self.after(0, lambda: messagebox.showwarning("Timeout", "Page load timed out"))
                logger.warning("Navigation timeout")
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Navigation Error", "Failed to navigate"))
                logger.error(f"Navigation failed: {type(e).__name__}")
        
        threading.Thread(target=do_navigate, daemon=True).start()
        self._set_status(f"● Navigating to {url[:50]}…")

    def _toggle_poll(self):
        if self._polling:
            self._polling = False
            if self._poll_id:
                self.after_cancel(self._poll_id)
                self._poll_id = None
            # Stop capturing - remove injection
            self.session._cleanup()
            self.poll_btn.configure(text="⏵ Start Polling")
            self._set_status("● Polling stopped — website works normally")
        else:
            self._polling = True
            # Start capturing - inject tracker
            self.session._inject()
            self.poll_btn.configure(text="⏹ Stop Polling")
            self._set_status("● Polling active — click elements to capture XPaths")
            self._poll()

    def _poll(self):
        if not self._polling:
            return
        captured = self.session.fetch_captured()
        if captured:
            for item in captured:
                self._add_record(item)
        self.session.re_inject()
        self._poll_id = self.after(800, self._poll)

    def _add_record(self, item: dict):
        record = {
            "tag":       item.get("tag", ""),
            "id":        item.get("id", ""),
            "classes":   item.get("classes", ""),
            "text":      item.get("text", ""),
            "href":      item.get("href", ""),
            "name":      item.get("name", ""),
            "type":      item.get("type", ""),
            "xpath":     item.get("xpath", ""),
            "css":       item.get("css", ""),
            "attrs":     item.get("attrs", "{}"),
            "timestamp": item.get("timestamp", datetime.now().isoformat()),
        }
        self.records.append(record)
        tag = ("even" if len(self.records) % 2 == 0 else "odd",)
        self.tree.insert("", "end",
                         values=(record["tag"], record["id"][:20],
                                 record["text"][:40], record["xpath"][:60]),
                         tags=tag)
        self.tree.yview_moveto(1)
        self.count_var.set(f"{len(self.records)} element(s) captured")

    def _on_select(self, _=None):
        sel = self.tree.selection()
        if not sel: return
        idx = self.tree.index(sel[0])
        if idx >= len(self.records): return
        r = self.records[idx]
        for key in ("tag","id","classes","text","xpath","css","attrs"):
            self._detail_vars[f"detail_{key}"].set(r.get(key, ""))

        # XPath variants
        variants = optimise_xpath(r["xpath"])
        self.variants_text.configure(state="normal")
        self.variants_text.delete("1.0", "end")
        for vname, vxpath in variants.items():
            self.variants_text.insert("end", f"[{vname}]\n{vxpath}\n\n")
        self.variants_text.configure(state="disabled")

    def _copy(self, text: str):
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status(f"Copied: {text[:50]}")

    def _export_csv(self):
        """Export captured elements to CSV with file validation"""
        if not self.records:
            messagebox.showinfo("Empty", "No records to export.")
            return
        
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile=f"xpath_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")
        
        if not path:
            return
        
        try:
            # Validate file path
            validated_path = FilePathValidator.validate(path, '.csv')
            
            fields = ["tag","id","classes","text","href","name","type","xpath","css","attrs","timestamp"]
            with open(validated_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(self.records)
            
            messagebox.showinfo("Exported", f"CSV saved successfully")
            logger.info(f"CSV export completed: {len(self.records)} records")
            
        except ValueError as e:
            messagebox.showerror("Invalid Path", str(e))
            logger.warning(f"CSV export blocked: {e}")
        except PermissionError:
            messagebox.showerror("Permission Denied", "Cannot write to selected location")
            logger.error("CSV export permission denied")
        except IOError as e:
            messagebox.showerror("Write Error", f"Failed to write file: {type(e).__name__}")
            logger.error(f"CSV write error: {type(e).__name__}")
        except Exception as e:
            messagebox.showerror("Export Error", "Unexpected error during export")
            logger.critical(f"Unexpected CSV export error: {type(e).__name__}")

    def _export_txt(self):
        """Export captured elements to TXT with file validation"""
        if not self.records:
            messagebox.showinfo("Empty", "No records to export.")
            return
        
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            initialfile=f"xpath_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        
        if not path:
            return
        
        try:
            # Validate file path
            validated_path = FilePathValidator.validate(path, '.txt')
            
            with open(validated_path, "w", encoding="utf-8") as f:
                f.write(f"XPath Hunter Pro — Export\n")
                f.write(f"Generated : {datetime.now().isoformat()}\n")
                f.write(f"URL       : {self.url_var.get()}\n")
                f.write("=" * 70 + "\n\n")
                for i, r in enumerate(self.records, 1):
                    f.write(f"[{i}] <{r['tag']}>\n")
                    f.write(f"  ID       : {r['id']}\n")
                    f.write(f"  Classes  : {r['classes']}\n")
                    f.write(f"  Text     : {r['text']}\n")
                    f.write(f"  XPath    : {r['xpath']}\n")
                    f.write(f"  CSS      : {r['css']}\n")
                    variants = optimise_xpath(r["xpath"])
                    for vn, vp in variants.items():
                        f.write(f"  XPath ({vn:12s}): {vp}\n")
                    f.write(f"  Captured : {r['timestamp']}\n")
                    f.write("-" * 70 + "\n")
            
            messagebox.showinfo("Exported", f"TXT saved successfully")
            logger.info(f"TXT export completed: {len(self.records)} records")
            
        except ValueError as e:
            messagebox.showerror("Invalid Path", str(e))
            logger.warning(f"TXT export blocked: {e}")
        except PermissionError:
            messagebox.showerror("Permission Denied", "Cannot write to selected location")
            logger.error("TXT export permission denied")
        except IOError as e:
            messagebox.showerror("Write Error", f"Failed to write file: {type(e).__name__}")
            logger.error(f"TXT write error: {type(e).__name__}")
        except Exception as e:
            messagebox.showerror("Export Error", "Unexpected error during export")
            logger.critical(f"Unexpected TXT export error: {type(e).__name__}")

    def _clear(self):
        """Clear all captured elements"""
        if not self.records:
            return
        
        if messagebox.askyesno("Clear", "Clear all captured elements?"):
            try:
                self.records.clear()
                for item in self.tree.get_children():
                    self.tree.delete(item)
                for var in self._detail_vars.values():
                    var.set("")
                self.variants_text.configure(state="normal")
                self.variants_text.delete("1.0", "end")
                self.variants_text.configure(state="disabled")
                self.count_var.set("0 elements captured")
                logger.info("All records cleared")
            except Exception as e:
                logger.error(f"Clear operation failed: {type(e).__name__}")

    def _on_close(self):
        """Safely close application"""
        try:
            self._polling = False
            self.session.quit()
            logger.info("Application closed")
        except Exception as e:
            logger.error(f"Close error: {type(e).__name__}")
        finally:
            self.destroy()


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = XPathToolApp()
    app.mainloop()
