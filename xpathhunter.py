"""
XPath Extraction Tool - Advanced Selenium-based Element Inspector
Captures XPath and CSS selectors via an always-on floating overlay injected
directly into the Selenium-controlled page (bubble in the bottom-right corner)
-- Start/Stop capturing, view captured locators, and export JSON/TXT without
ever leaving the browser or coming back to this desktop window. This window
just launches the browser and silently mirrors everything into a CSV/TXT-
exportable table in the background.
SECURITY HARDENED VERSION

Developed by: UPADRASTA HARSHA
Date: August 6, 2026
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
INJECT_JS = r"""
(function () {
  if (window.__xpathToolActive) return;
  window.__xpathToolActive = true;
  window.__capturedElements = window.__capturedElements || [];

  var ORIGIN = location.origin;
  var STATE_KEY = 'xph_state::' + ORIGIN;

  var capturing = false;
  var locked = false;
  var panelOpen = false;
  var captured = [];
  var hoverEl = null;
  var overlayDiv = null, tooltipDiv = null, toastDiv = null;
  var widgetHost = null, shadow = null;

  // ── Persistence (localStorage, per-origin, synchronous — no extension APIs) ─
  function loadState() {
    try {
      var raw = localStorage.getItem(STATE_KEY);
      if (raw) {
        var s = JSON.parse(raw);
        captured = s.captured || [];
        capturing = !!s.capturing;
        panelOpen = !!s.panelOpen;
      }
    } catch (e) {}
  }
  function saveState() {
    try { localStorage.setItem(STATE_KEY, JSON.stringify({ captured: captured, capturing: capturing, panelOpen: panelOpen, updatedAt: Date.now() })); } catch (e) {}
  }

  // ── Deep element resolution ───────────────────────────────────────────────
  function deepTarget(e) {
    var path = e.composedPath ? e.composedPath() : [e.target];
    for (var i = 0; i < path.length; i++) { if (path[i].nodeType === 1) return path[i]; }
    return e.target;
  }

  // ── String escaping ──────────────────────────────────────────────────────
  function cssEscape(v) { return (window.CSS && CSS.escape) ? CSS.escape(v) : String(v).replace(/([^\w-])/g, '\\$1'); }
  function escAttr(v) { return String(v).replace(/\\/g, '\\\\').replace(/"/g, "'"); }
  function escJs(v) { return String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'"); }
  function escPy(v) { return String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"'); }
  function escHtml(v) {
    return String(v || '').replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function countCSS(css) { try { return document.querySelectorAll(css).length; } catch (e) { return -1; } }
  function countXPath(xp) {
    try { return document.evaluate(xp, document, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null).snapshotLength; }
    catch (e) { return -1; }
  }

  var ROLE_SEL = {
    button: 'button, input[type="button"], input[type="submit"], input[type="reset"], input[type="image"], [role="button"]',
    link: 'a[href], [role="link"]',
    textbox: 'input:not([type]), input[type="text"], input[type="email"], input[type="tel"], input[type="url"], input[type="number"], input[type="password"], textarea, [role="textbox"]',
    searchbox: 'input[type="search"], [role="searchbox"]',
    checkbox: 'input[type="checkbox"], [role="checkbox"]',
    radio: 'input[type="radio"], [role="radio"]',
    combobox: 'select:not([multiple]), [role="combobox"]',
    listbox: 'select[multiple], [role="listbox"]',
    slider: 'input[type="range"], [role="slider"]',
    heading: 'h1, h2, h3, h4, h5, h6, [role="heading"]',
    img: 'img, [role="img"]',
    navigation: 'nav, [role="navigation"]',
    list: 'ul, ol, [role="list"]',
    listitem: 'li, [role="listitem"]',
    table: 'table, [role="table"]',
    option: 'option, [role="option"]',
    form: 'form, [role="form"]',
    dialog: 'dialog, [role="dialog"]'
  };

  function computeRole(el) {
    var explicit = el.getAttribute('role');
    if (explicit) return explicit;
    var tag = el.tagName.toLowerCase();
    var type = (el.getAttribute('type') || '').toLowerCase();
    if (tag === 'button') return 'button';
    if (tag === 'a' && el.hasAttribute('href')) return 'link';
    if (tag === 'img') return 'img';
    if (tag === 'select') return el.multiple ? 'listbox' : 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'input') {
      if (['button', 'submit', 'reset', 'image'].indexOf(type) !== -1) return 'button';
      if (type === 'checkbox') return 'checkbox';
      if (type === 'radio') return 'radio';
      if (type === 'range') return 'slider';
      if (type === 'search') return 'searchbox';
      return 'textbox';
    }
    if (/^h[1-6]$/.test(tag)) return 'heading';
    if (tag === 'nav') return 'navigation';
    if (tag === 'ul' || tag === 'ol') return 'list';
    if (tag === 'li') return 'listitem';
    if (tag === 'table') return 'table';
    if (tag === 'option') return 'option';
    if (tag === 'form') return 'form';
    if (tag === 'dialog') return 'dialog';
    return null;
  }

  function computeAccessibleName(el) {
    var ariaLabel = el.getAttribute('aria-label');
    if (ariaLabel && ariaLabel.trim()) return ariaLabel.trim();
    var labelledby = el.getAttribute('aria-labelledby');
    if (labelledby) {
      var txt = labelledby.split(/\s+/).map(function (id) { var n = document.getElementById(id); return n ? n.textContent.trim() : ''; }).filter(Boolean).join(' ');
      if (txt) return txt;
    }
    if (el.labels && el.labels.length && el.labels[0].textContent.trim()) return el.labels[0].textContent.trim();
    if (el.tagName === 'IMG' && el.alt && el.alt.trim()) return el.alt.trim();
    if (el.tagName === 'INPUT') {
      var type = (el.getAttribute('type') || '').toLowerCase();
      if (['submit', 'button', 'reset'].indexOf(type) !== -1 && el.value) return el.value.trim();
    }
    var text = (el.innerText || el.textContent || '').trim();
    if (text && text.length <= 80 && el.children.length <= 2) return text;
    var title = el.getAttribute('title');
    if (title && title.trim()) return title.trim();
    return null;
  }

  function countByRoleName(role, name) {
    var sel = ROLE_SEL[role] || ('[role="' + cssEscape(role) + '"]');
    var n = 0;
    try {
      var nodes = document.querySelectorAll(sel);
      for (var i = 0; i < nodes.length; i++) { if (computeAccessibleName(nodes[i]) === name) { n++; if (n >= 2) break; } }
    } catch (e) { return -1; }
    return n;
  }
  function countByLabel(text) {
    var n = 0;
    var nodes = document.querySelectorAll('input, textarea, select');
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (node.labels && node.labels.length && node.labels[0].textContent.trim() === text) { n++; if (n >= 2) break; }
    }
    return n;
  }
  function countByText(text) {
    var n = 0;
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT);
    var node;
    while ((node = walker.nextNode())) { if (node.children.length === 0 && node.textContent.trim() === text) { n++; if (n >= 2) break; } }
    return n;
  }

  function relativeXPath(el) {
    function build(node) {
      if (!node || node === document.documentElement) return '';
      if (node.id && /^[a-zA-Z][\w:-]*$/.test(node.id) && countXPath('//*[@id="' + node.id + '"]') === 1) return '//*[@id="' + node.id + '"]';
      var tag = node.tagName.toLowerCase();
      var parentChildren = (node.parentNode && node.parentNode.children) ? node.parentNode.children : [];
      var sibs = [];
      for (var i = 0; i < parentChildren.length; i++) { if (parentChildren[i].tagName === node.tagName) sibs.push(parentChildren[i]); }
      var idx = sibs.length > 1 ? ('[' + (sibs.indexOf(node) + 1) + ']') : '';
      return build(node.parentNode) + '/' + tag + idx;
    }
    return build(el) || absoluteXPath(el);
  }
  function absoluteXPath(el) {
    function build(node) {
      if (!node || node.nodeType !== 1) return '';
      if (node === document.documentElement) return '/html';
      var tag = node.tagName.toLowerCase();
      var parentChildren = (node.parentNode && node.parentNode.children) ? node.parentNode.children : [];
      var sibs = [];
      for (var i = 0; i < parentChildren.length; i++) { if (parentChildren[i].tagName === node.tagName) sibs.push(parentChildren[i]); }
      return build(node.parentNode) + '/' + tag + '[' + (sibs.indexOf(node) + 1) + ']';
    }
    return build(el);
  }
  function cssPathSelector(el) {
    function build(node) {
      if (!node || node.nodeType !== 1 || node.tagName === 'HTML') return 'html';
      if (node.id) return '#' + cssEscape(node.id);
      var tag = node.tagName.toLowerCase();
      var parentChildren = (node.parentNode && node.parentNode.children) ? node.parentNode.children : [];
      var sibs = [];
      for (var i = 0; i < parentChildren.length; i++) { if (parentChildren[i].tagName === node.tagName) sibs.push(parentChildren[i]); }
      var nth = sibs.length > 1 ? (':nth-of-type(' + (sibs.indexOf(node) + 1) + ')') : '';
      return build(node.parentNode) + ' > ' + tag + nth;
    }
    return build(el);
  }

  // ── Playwright-first locator engine ──────────────────────────────────────
  function getSelectors(el) {
    var tag = el.tagName.toLowerCase();
    var variants = [];

    var testAttrs = ['data-testid', 'data-test-id', 'data-cy', 'data-qa', 'data-test'];
    for (var ti = 0; ti < testAttrs.length; ti++) {
      var a = testAttrs[ti];
      var v = el.getAttribute(a);
      if (v) {
        var tcss = '[' + a + '="' + escAttr(v) + '"]';
        variants.push({
          kind: 'testid', label: 'Test ID (' + a + ')', css: tcss, xpath: '//*[@' + a + '="' + escAttr(v) + '"]',
          pwCall: a === 'data-testid' ? ("getByTestId('" + escJs(v) + "')") : ("locator('" + escJs(tcss) + "')"),
          pwCallPy: a === 'data-testid' ? ('get_by_test_id("' + escPy(v) + '")') : ('locator("' + escPy(tcss) + '")'),
          unique: countCSS(tcss) === 1
        });
        break;
      }
    }

    var role = computeRole(el);
    var name = computeAccessibleName(el);
    if (role && name) {
      var rx;
      if (el.getAttribute('aria-label') === name) rx = '//' + tag + '[@aria-label="' + escAttr(name) + '"]';
      else if (tag === 'img' && el.alt === name) rx = '//img[@alt="' + escAttr(name) + '"]';
      else if (el.value === name) rx = '//' + tag + '[@value="' + escAttr(name) + '"]';
      else if (el.getAttribute('title') === name) rx = '//*[@title="' + escAttr(name) + '"]';
      else rx = '//' + tag + '[normalize-space(text())="' + escAttr(name) + '"]';
      variants.push({
        kind: 'role', label: 'Role: ' + role, css: null, xpath: rx,
        pwCall: "getByRole('" + role + "', { name: '" + escJs(name) + "' })",
        pwCallPy: 'get_by_role("' + role + '", name="' + escPy(name) + '")',
        unique: countByRoleName(role, name) === 1
      });
    }

    if (el.labels && el.labels.length) {
      var labelText = el.labels[0].textContent.trim();
      if (labelText) {
        var lxp = el.id ? ('//*[@id="' + escAttr(el.id) + '"]') : relativeXPath(el);
        var lcss = el.id ? ('#' + cssEscape(el.id)) : null;
        variants.push({
          kind: 'label', label: 'Label', css: lcss, xpath: lxp,
          pwCall: "getByLabel('" + escJs(labelText) + "')",
          pwCallPy: 'get_by_label("' + escPy(labelText) + '")',
          unique: countByLabel(labelText) === 1
        });
      }
    }

    var placeholder = el.getAttribute('placeholder');
    if (placeholder) {
      var pcss = '[placeholder="' + escAttr(placeholder) + '"]';
      variants.push({
        kind: 'placeholder', label: 'Placeholder', css: pcss, xpath: '//*[@placeholder="' + escAttr(placeholder) + '"]',
        pwCall: "getByPlaceholder('" + escJs(placeholder) + "')",
        pwCallPy: 'get_by_placeholder("' + escPy(placeholder) + '")',
        unique: countCSS(pcss) === 1
      });
    }

    var text = (el.innerText || el.textContent || '').trim();
    if (text && text.length <= 60 && el.children.length === 0) {
      variants.push({
        kind: 'text', label: 'Text', css: null, xpath: '//' + tag + '[normalize-space(text())="' + escAttr(text) + '"]',
        pwCall: "getByText('" + escJs(text) + "')",
        pwCallPy: 'get_by_text("' + escPy(text) + '")',
        unique: countByText(text) === 1
      });
    }

    if (tag === 'img' && el.alt) {
      var acss = 'img[alt="' + escAttr(el.alt) + '"]';
      variants.push({
        kind: 'alt', label: 'Alt Text', css: acss, xpath: '//img[@alt="' + escAttr(el.alt) + '"]',
        pwCall: "getByAltText('" + escJs(el.alt) + "')",
        pwCallPy: 'get_by_alt_text("' + escPy(el.alt) + '")',
        unique: countCSS(acss) === 1
      });
    }

    var title = el.getAttribute('title');
    if (title) {
      var ttcss = '[title="' + escAttr(title) + '"]';
      variants.push({
        kind: 'title', label: 'Title', css: ttcss, xpath: '//*[@title="' + escAttr(title) + '"]',
        pwCall: "getByTitle('" + escJs(title) + "')",
        pwCallPy: 'get_by_title("' + escPy(title) + '")',
        unique: countCSS(ttcss) === 1
      });
    }

    if (el.id && /^[a-zA-Z][\w:-]*$/.test(el.id)) {
      var idcss = '#' + cssEscape(el.id);
      variants.push({
        kind: 'cssid', label: 'ID', css: idcss, xpath: '//*[@id="' + escAttr(el.id) + '"]',
        pwCall: "locator('" + idcss + "')", pwCallPy: 'locator("' + idcss + '")',
        unique: countCSS(idcss) === 1
      });
    }

    var nameAttr = el.getAttribute('name');
    if (nameAttr) {
      var ncss = tag + '[name="' + escAttr(nameAttr) + '"]';
      variants.push({
        kind: 'name', label: 'Name attribute', css: ncss, xpath: '//' + tag + '[@name="' + escAttr(nameAttr) + '"]',
        pwCall: "locator('" + escJs(ncss) + "')", pwCallPy: 'locator("' + escPy(ncss) + '")',
        unique: countCSS(ncss) === 1
      });
    }

    var relXp = relativeXPath(el);
    var cssPath = cssPathSelector(el);
    variants.push({
      kind: 'csspath', label: 'CSS Path', css: cssPath, xpath: relXp,
      pwCall: "locator('" + escJs(cssPath) + "')", pwCallPy: 'locator("' + escPy(cssPath) + '")',
      unique: countCSS(cssPath) === 1
    });

    variants.push({
      kind: 'relxpath', label: 'Relative XPath', css: null, xpath: relXp,
      pwCall: "locator('xpath=" + escJs(relXp) + "')", pwCallPy: 'locator("xpath=' + escPy(relXp) + '")',
      unique: countXPath(relXp) === 1
    });

    var absXp = absoluteXPath(el);
    variants.push({
      kind: 'absxpath', label: 'Absolute XPath (fallback)', css: null, xpath: absXp,
      pwCall: "locator('xpath=" + escJs(absXp) + "')", pwCallPy: 'locator("xpath=' + escPy(absXp) + '")',
      unique: true
    });

    var recommended = null;
    for (var vi = 0; vi < variants.length; vi++) { if (variants[vi].unique === true) { recommended = variants[vi]; break; } }
    if (!recommended) recommended = variants[variants.length - 1];
    return { variants: variants, recommended: recommended };
  }

  // ── Breadcrumb ────────────────────────────────────────────────────────────
  function breadcrumb(el) {
    var parts = [];
    var node = el;
    while (node && node.nodeType === 1 && parts.length < 6) {
      var label = node.tagName.toLowerCase();
      if (node.id) label += '#' + node.id;
      else if (typeof node.className === 'string' && node.className.trim()) label += '.' + node.className.trim().split(/\s+/).slice(0, 2).join('.');
      parts.unshift(label);
      node = node.parentElement;
    }
    return parts.join(' > ');
  }

  // ── Hover overlay / tooltip / toast ──────────────────────────────────────
  function createOverlay() {
    var d = document.createElement('div');
    d.id = '__xpt_overlay';
    Object.assign(d.style, { position: 'fixed', top: 0, left: 0, width: '100%', height: '100%', zIndex: 2147483645, pointerEvents: 'none' });
    document.documentElement.appendChild(d);
    return d;
  }
  function createTooltip() {
    var t = document.createElement('div');
    t.id = '__xpt_tooltip';
    Object.assign(t.style, {
      position: 'fixed', zIndex: 2147483647, background: '#0F1117', color: '#FF5722',
      fontFamily: 'Consolas, monospace', fontSize: '11px', padding: '8px 11px', borderRadius: '5px',
      border: '1px solid #FF5722', maxWidth: '460px', pointerEvents: 'none', display: 'none',
      lineHeight: '1.6', whiteSpace: 'pre-wrap', wordBreak: 'break-all', boxShadow: '0 4px 18px rgba(0,0,0,0.5)'
    });
    document.documentElement.appendChild(t);
    return t;
  }
  function createToast() {
    var t = document.createElement('div');
    t.id = '__xpt_toast';
    Object.assign(t.style, {
      position: 'fixed', bottom: '86px', left: '50%', transform: 'translateX(-50%)', zIndex: 2147483647,
      background: '#1A1D2E', color: '#4CAF50', fontFamily: 'Consolas, monospace', fontSize: '12px', fontWeight: 'bold',
      padding: '9px 18px', borderRadius: '20px', border: '1px solid #4CAF50', pointerEvents: 'none', display: 'none',
      boxShadow: '0 4px 18px rgba(0,0,0,0.5)', transition: 'opacity 0.2s'
    });
    document.documentElement.appendChild(t);
    return t;
  }
  function showToast(msg, color) {
    color = color || '#4CAF50';
    if (!toastDiv) toastDiv = createToast();
    toastDiv.textContent = msg;
    toastDiv.style.color = color; toastDiv.style.borderColor = color;
    toastDiv.style.display = 'block'; toastDiv.style.opacity = '1';
    clearTimeout(showToast._t);
    showToast._t = setTimeout(function () { toastDiv.style.opacity = '0'; setTimeout(function () { toastDiv.style.display = 'none'; }, 200); }, 1500);
  }

  function drawOutline(el) {
    if (!overlayDiv) overlayDiv = createOverlay();
    overlayDiv.innerHTML = '';
    var rect = el.getBoundingClientRect();
    var outline = document.createElement('div');
    Object.assign(outline.style, {
      position: 'fixed', top: rect.top + 'px', left: rect.left + 'px', width: rect.width + 'px', height: rect.height + 'px',
      outline: (locked ? '2px solid #4CAF50' : '2px solid #FF5722'), background: 'rgba(255,87,34,0.12)', pointerEvents: 'none'
    });
    overlayDiv.appendChild(outline);
  }

  function highlightElement(el) {
    if (hoverEl === el) return;
    hoverEl = el;
    drawOutline(el);
    if (!tooltipDiv) tooltipDiv = createTooltip();
    var sel = getSelectors(el);
    var rect = el.getBoundingClientRect();
    var tag = el.tagName.toLowerCase();
    var id = el.id ? ('#' + el.id) : '';
    var uniqTxt = sel.recommended.unique === false ? ' \u26A0 not unique' : sel.recommended.unique ? ' \u2713 unique' : '';
    tooltipDiv.textContent =
      (locked ? '\uD83D\uDD12 LOCKED \u00B7 Alt+Click or Esc to unlock\n' : '') + breadcrumb(el) + '\n' +
      '<' + tag + id + '>\n' +
      sel.recommended.label + uniqTxt + '\n' +
      (sel.recommended.pwCall || sel.recommended.xpath);
    var tx = rect.left, ty = rect.bottom + 8;
    if (ty + 110 > window.innerHeight) ty = rect.top - 100;
    if (ty < 0) ty = 4;
    if (tx + 470 > window.innerWidth) tx = window.innerWidth - 476;
    if (tx < 0) tx = 4;
    Object.assign(tooltipDiv.style, { top: ty + 'px', left: tx + 'px', display: 'block' });
  }
  function clearHighlight() {
    if (locked) return;
    hoverEl = null;
    if (overlayDiv) overlayDiv.innerHTML = '';
    if (tooltipDiv) tooltipDiv.style.display = 'none';
  }

  function locateAndFlash(rec) {
    var el = null;
    try {
      if (rec.recommended.css) el = document.querySelector(rec.recommended.css);
      else if (rec.recommended.xpath) el = document.evaluate(rec.recommended.xpath, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
    } catch (e) {}
    if (!el) { showToast('\u2715 Not found on this page', '#F44336'); return; }
    el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    var orig = el.style.outline;
    el.style.outline = '3px solid #4CAF50';
    setTimeout(function () { el.style.outline = orig; }, 900);
  }

  // ── Python-compatible flat record (feeds the desktop app's table/export) ──
  function toolRecord(el, sel) {
    var attrs = {};
    for (var i = 0; i < el.attributes.length; i++) { attrs[el.attributes[i].name] = el.attributes[i].value; }
    var rec = sel.recommended;
    return {
      tag: el.tagName.toLowerCase(), id: el.id || '', classes: el.className || '',
      text: (el.innerText || el.textContent || '').trim().slice(0, 80),
      href: el.getAttribute('href') || '', name: el.getAttribute('name') || '',
      type: el.getAttribute('type') || '',
      xpath: rec.xpath || '', css: rec.css || '', kind: rec.kind, label: rec.label,
      unique: !!rec.unique, pw_js: rec.pwCall || '', pw_py: rec.pwCallPy || '',
      variants: JSON.stringify(sel.variants), attrs: JSON.stringify(attrs),
      timestamp: new Date().toISOString()
    };
  }

  // ── Capture ───────────────────────────────────────────────────────────────
  function captureElement(el) {
    var sel = getSelectors(el);
    var record = {
      id: 'xpt_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      tag: el.tagName.toLowerCase(), elId: el.id || '', classes: el.className || '',
      text: (el.innerText || el.textContent || '').trim().slice(0, 80),
      recommended: sel.recommended, variants: sel.variants,
      timestamp: new Date().toISOString(), url: location.href
    };
    captured.push(record);
    window.__capturedElements.push(toolRecord(el, sel)); // drained by the Python app in the background
    saveState();
    var orig = el.style.outline;
    el.style.outline = '3px solid #4CAF50';
    setTimeout(function () { el.style.outline = orig; }, 500);
    renderWidgetList();
    updateBadge();
    return record;
  }
  function deleteRecord(id) {
    captured = captured.filter(function (r) { return r.id !== id; });
    saveState();
    renderWidgetList(); updateBadge();
  }
  function clearAllRecords() {
    captured = [];
    saveState();
    renderWidgetList(); updateBadge();
  }

  // ── Event handlers ────────────────────────────────────────────────────────
  function onMouseOver(e) { if (!capturing || locked) return; var el = deepTarget(e); if (el && el.nodeType === 1 && el.id !== '__xpt_widget_host') highlightElement(el); }
  function onMouseOut() { if (!capturing) return; clearHighlight(); }
  function onMouseMove() { if (capturing && hoverEl && !locked) drawOutline(hoverEl); }

  function onClick(e) {
    if (!capturing) return;
    if (widgetHost && widgetHost.contains(e.target)) return;
    e.preventDefault(); e.stopPropagation();
    var el = deepTarget(e);
    if (!el || el.nodeType !== 1) return;

    if (e.altKey) {
      locked = !locked;
      if (locked) { hoverEl = el; highlightElement(el); showToast('\uD83D\uDD12 Locked \u2014 Alt+Click or Esc to unlock', '#4CAF50'); }
      else { clearHighlight(); showToast('Unlocked', '#FF5722'); }
      return;
    }
    if (e.ctrlKey || e.metaKey) {
      var sel = getSelectors(el);
      try { navigator.clipboard.writeText(sel.recommended.pwCall || sel.recommended.xpath); } catch (err) {}
      showToast('\uD83D\uDCCB Copied: ' + sel.recommended.label, '#2196F3');
      return;
    }
    captureElement(el);
    showToast('\u2713 Captured (' + captured.length + ')');
  }

  function onKeyDown(e) {
    if (!capturing) return;
    if (e.key === 'Escape') {
      if (locked) { locked = false; clearHighlight(); showToast('Unlocked', '#FF5722'); }
      else { setCapturing(false); showToast('Capture mode off', '#FF5722'); }
    }
  }

  function setCapturing(next) {
    capturing = next;
    window.__xpathToolTracking = capturing; // read by the Python app's re_inject/status checks
    if (capturing) {
      document.addEventListener('mouseover', onMouseOver, true);
      document.addEventListener('mouseout', onMouseOut, true);
      document.addEventListener('mousemove', onMouseMove, true);
      document.addEventListener('click', onClick, true);
      document.addEventListener('keydown', onKeyDown, true);
      document.body.style.cursor = 'crosshair';
    } else {
      locked = false;
      document.removeEventListener('mouseover', onMouseOver, true);
      document.removeEventListener('mouseout', onMouseOut, true);
      document.removeEventListener('mousemove', onMouseMove, true);
      document.removeEventListener('click', onClick, true);
      document.removeEventListener('keydown', onKeyDown, true);
      document.body.style.cursor = '';
      clearHighlight();
      if (overlayDiv) overlayDiv.innerHTML = '';
      if (tooltipDiv) tooltipDiv.style.display = 'none';
    }
    saveState();
    updateStartBtn();
  }

  // ── Floating on-page widget (Shadow DOM isolated) ───────────────────────
  function buildWidget() {
    widgetHost = document.createElement('div');
    widgetHost.id = '__xpt_widget_host';
    Object.assign(widgetHost.style, { position: 'fixed', zIndex: 2147483646, bottom: '20px', right: '20px', fontFamily: 'Consolas, monospace' });
    document.documentElement.appendChild(widgetHost);
    shadow = widgetHost.attachShadow({ mode: 'open' });
    shadow.innerHTML =
      '<style>' +
      '* { box-sizing: border-box; }' +
      '.bubble { width: 46px; height: 46px; border-radius: 50%; background: #FF5722; color: #fff; display: flex; align-items: center; justify-content: center; font-size: 20px; cursor: pointer; box-shadow: 0 3px 12px rgba(0,0,0,0.4); position: relative; user-select: none; }' +
      '.bubble.on { background: #4CAF50; }' +
      '.badge { position: absolute; top: -4px; right: -4px; background: #2196F3; color: #fff; border-radius: 9px; font-size: 9px; padding: 1px 5px; min-width: 14px; text-align: center; font-family: Consolas, monospace; }' +
      '.panel { position: absolute; bottom: 56px; right: 0; width: 300px; max-height: 420px; background: #0F1117; border: 1px solid #252840; border-radius: 8px; box-shadow: 0 6px 24px rgba(0,0,0,0.5); color: #E8EAF6; font-size: 11px; display: flex; flex-direction: column; overflow: hidden; }' +
      '.p-head { background: #1A1D2E; padding: 8px 10px; display: flex; align-items: center; justify-content: space-between; }' +
      '.p-title { color: #FF5722; font-weight: bold; font-size: 12px; }' +
      '.p-close { background: none; border: none; color: #7986CB; cursor: pointer; font-size: 13px; }' +
      '.p-start { margin: 8px 10px; padding: 8px; border: none; border-radius: 5px; font-weight: bold; cursor: pointer; color: #fff; background: #FF5722; font-family: Consolas, monospace; font-size: 11.5px; }' +
      '.p-start.on { background: #4CAF50; }' +
      '.p-hint { padding: 0 10px 6px; color: #454A6E; font-size: 9px; line-height: 1.5; }' +
      '.p-search { margin: 0 10px 6px; padding: 5px 7px; background: #1A1D2E; border: 1px solid #252840; color: #E8EAF6; border-radius: 4px; font-family: Consolas, monospace; font-size: 10.5px; }' +
      '.p-list { overflow-y: auto; flex: 1; padding: 0 8px; min-height: 30px; max-height: 190px; }' +
      '.p-empty { color: #303560; text-align: center; padding: 16px 8px; font-size: 10.5px; }' +
      '.w-item { background: #1A1D2E; border-left: 2px solid #FF5722; border-radius: 0 4px 4px 0; padding: 6px 8px; margin-bottom: 4px; cursor: pointer; }' +
      '.w-item-top { display: flex; justify-content: space-between; align-items: center; }' +
      '.w-tag { color: #FF5722; font-weight: bold; }' +
      '.w-id { color: #2196F3; margin-left: 3px; }' +
      '.w-actions button { background: none; border: none; color: #7986CB; cursor: pointer; font-size: 11px; margin-left: 4px; }' +
      '.w-actions button:hover { color: #fff; }' +
      '.w-loc { color: #4CAF50; font-size: 10px; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }' +
      '.w-detail { display: none; margin-top: 6px; border-top: 1px solid #252840; padding-top: 6px; }' +
      '.w-detail.on { display: block; }' +
      '.w-detail-row { font-size: 9.5px; color: #9E9E9E; margin-bottom: 3px; word-break: break-all; }' +
      '.w-detail-row b { color: #7986CB; }' +
      '.w-detail-row code { color: #B2EBF2; }' +
      '.p-foot { display: flex; gap: 5px; padding: 8px 10px; border-top: 1px solid #1A1D2E; }' +
      '.p-foot button { flex: 1; border: none; border-radius: 4px; padding: 6px 0; font-size: 9.5px; font-weight: bold; cursor: pointer; color: #fff; font-family: Consolas, monospace; }' +
      '.b-json { background: #6A1B9A; } .b-txt { background: #00695C; } .b-clr { background: #B71C1C; }' +
      '</style>' +
      '<div class="panel" id="panel" style="display:none">' +
      '<div class="p-head"><span class="p-title">\u26A1 XPath Hunter</span><button class="p-close" id="pClose">\u2715</button></div>' +
      '<button class="p-start" id="pStart">\u25B6 Start Capturing</button>' +
      '<div class="p-hint">Click = capture \u00B7 Alt+Click = lock \u00B7 Ctrl+Click = quick copy \u00B7 Esc = stop</div>' +
      '<input class="p-search" id="pSearch" placeholder="\uD83D\uDD0D filter captured...">' +
      '<div class="p-list" id="pList"></div>' +
      '<div class="p-foot">' +
      '<button class="b-json" id="bJson">JSON</button>' +
      '<button class="b-txt" id="bTxt">TXT</button>' +
      '<button class="b-clr" id="bClr">Clear</button>' +
      '</div>' +
      '</div>' +
      '<div class="bubble" id="bubble">\u26A1<span class="badge" id="badge" style="display:none">0</span></div>';

    shadow.getElementById('bubble').addEventListener('click', function () {
      panelOpen = !panelOpen;
      shadow.getElementById('panel').style.display = panelOpen ? 'flex' : 'none';
      saveState();
    });
    shadow.getElementById('pClose').addEventListener('click', function () { panelOpen = false; shadow.getElementById('panel').style.display = 'none'; saveState(); });
    shadow.getElementById('pStart').addEventListener('click', function () { setCapturing(!capturing); });
    shadow.getElementById('pSearch').addEventListener('input', renderWidgetList);
    shadow.getElementById('bJson').addEventListener('click', function () { widgetExport('json'); });
    shadow.getElementById('bTxt').addEventListener('click', function () { widgetExport('txt'); });
    shadow.getElementById('bClr').addEventListener('click', function () { if (captured.length && confirm('Clear all captured elements?')) clearAllRecords(); });

    shadow.getElementById('panel').style.display = panelOpen ? 'flex' : 'none';
    updateStartBtn();
    updateBadge();
    renderWidgetList();
  }

  function updateStartBtn() {
    if (!shadow) return;
    var btn = shadow.getElementById('pStart');
    var bubble = shadow.getElementById('bubble');
    if (!btn) return;
    btn.textContent = capturing ? '\u23F9 Stop Capturing' : '\u25B6 Start Capturing';
    btn.className = 'p-start' + (capturing ? ' on' : '');
    bubble.className = 'bubble' + (capturing ? ' on' : '');
  }
  function updateBadge() {
    if (!shadow) return;
    var b = shadow.getElementById('badge');
    if (!b) return;
    b.textContent = captured.length;
    b.style.display = captured.length ? 'inline-block' : 'none';
  }

  function renderWidgetList() {
    if (!shadow) return;
    var list = shadow.getElementById('pList');
    var q = (shadow.getElementById('pSearch') && shadow.getElementById('pSearch').value || '').toLowerCase().trim();
    var data = captured;
    if (q) {
      data = captured.filter(function (r) {
        return (r.tag + ' ' + r.elId + ' ' + r.text + ' ' + (r.recommended.xpath || '') + ' ' + (r.recommended.css || '')).toLowerCase().indexOf(q) !== -1;
      });
    }
    list.innerHTML = '';
    if (!data.length) {
      var e = document.createElement('div');
      e.className = 'p-empty';
      e.textContent = captured.length ? 'No matches for that filter.' : 'Hit Start, then click elements on the page to capture them here.';
      list.appendChild(e);
      return;
    }
    data.slice().reverse().forEach(function (rec) {
      var item = document.createElement('div');
      item.className = 'w-item';
      var loc = rec.recommended.pwCall || rec.recommended.xpath;
      item.innerHTML =
        '<div class="w-item-top">' +
        '<span><span class="w-tag">&lt;' + rec.tag + '&gt;</span>' + (rec.elId ? ('<span class="w-id">#' + escHtml(rec.elId) + '</span>') : '') + '</span>' +
        '<span class="w-actions">' +
        '<button data-act="hl" title="Highlight on page">\uD83D\uDC41</button>' +
        '<button data-act="cp" title="Copy locator">\u2398</button>' +
        '<button data-act="del" title="Delete">\u2715</button>' +
        '</span>' +
        '</div>' +
        '<div class="w-loc">' + escHtml(loc) + '</div>' +
        '<div class="w-detail">' +
        '<div class="w-detail-row"><b>PW JS:</b> <code>' + escHtml(rec.recommended.pwCall || ("locator('" + (rec.recommended.css || '') + "')")) + '</code></div>' +
        '<div class="w-detail-row"><b>PW PY:</b> <code>' + escHtml(rec.recommended.pwCallPy || '') + '</code></div>' +
        '<div class="w-detail-row"><b>XPath:</b> <code>' + escHtml(rec.recommended.xpath || '\u2014') + '</code></div>' +
        '<div class="w-detail-row"><b>CSS:</b> <code>' + escHtml(rec.recommended.css || '\u2014') + '</code></div>' +
        '</div>';
      item.addEventListener('click', function (e) {
        var act = e.target.getAttribute('data-act');
        if (act === 'hl') { locateAndFlash(rec); return; }
        if (act === 'cp') { try { navigator.clipboard.writeText(rec.recommended.pwCall || rec.recommended.xpath); } catch (err) {} showToast('\uD83D\uDCCB Copied', '#2196F3'); return; }
        if (act === 'del') { deleteRecord(rec.id); return; }
        item.querySelector('.w-detail').classList.toggle('on');
      });
      list.appendChild(item);
    });
  }

  function widgetExport(fmt) {
    if (!captured.length) return;
    var content, filename, type;
    if (fmt === 'json') { content = JSON.stringify(captured, null, 2); filename = 'xpath_capture.json'; type = 'application/json'; }
    else {
      content = 'XPath Hunter Pro \u2014 Export\nDate: ' + new Date().toISOString() + '\n' + new Array(61).join('=') + '\n\n';
      captured.forEach(function (r, i) {
        content += '[' + (i + 1) + '] <' + r.tag + '>\n' +
          '  Best   : ' + r.recommended.label + '\n' +
          '  PW JS  : ' + (r.recommended.pwCall || '') + '\n' +
          '  PW PY  : ' + (r.recommended.pwCallPy || '') + '\n' +
          '  XPath  : ' + (r.recommended.xpath || '\u2014') + '\n' +
          '  CSS    : ' + (r.recommended.css || '\u2014') + '\n' +
          '  URL    : ' + r.url + '\n' + new Array(61).join('-') + '\n';
      });
      filename = 'xpath_capture.txt'; type = 'text/plain';
    }
    var blob = new Blob([content], { type: type });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
    showToast('\u2B07 Exported ' + filename, '#6A1B9A');
  }

  // ── Cleanup (called by the Python app when it wants to fully detach) ─────
  window.__xpathToolCleanup = function () {
    setCapturing(false);
    if (widgetHost) { widgetHost.remove(); widgetHost = null; shadow = null; }
    if (overlayDiv) { overlayDiv.remove(); overlayDiv = null; }
    if (tooltipDiv) { tooltipDiv.remove(); tooltipDiv = null; }
    if (toastDiv) { toastDiv.remove(); toastDiv = null; }
  };

  // ── Init ─────────────────────────────────────────────────────────────────
  loadState();
  window.__xpathToolTracking = capturing;
  function init() {
    buildWidget();
    if (capturing) { capturing = false; setCapturing(true); } // re-attach listeners for persisted "on" state
  }
  if (document.body) init();
  else document.addEventListener('DOMContentLoaded', init, { once: true });

  console.log('[XPath Hunter] On-page overlay active — click the bubble bottom-right to start.');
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
        """Inject the on-page overlay widget. Start/Stop capturing is now controlled
        entirely from the overlay's own bubble/panel inside the browser page — this
        just makes sure the widget exists; it does NOT force capturing on. The widget
        restores its own last on/off state per-origin from localStorage."""
        with self._driver_lock:
            if self.driver:
                try:
                    self.driver.execute_script(INJECT_JS)
                    logger.debug("On-page overlay injected")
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
        """Re-inject the overlay widget after navigation (fresh page = fresh JS
        context, so the widget needs rebuilding). Does NOT touch the capturing
        on/off state — the widget restores that itself from localStorage per
        origin, so Start/Stop set from the overlay persists across same-site
        navigation without this class ever forcing it back on."""
        try:
            with self._driver_lock:
                if self.driver:
                    active = self.driver.execute_script("return window.__xpathToolActive || false;")
                    if not active:
                        self._inject()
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
def format_variants(variants_json: str) -> str:
    """Pretty-print the JS-side priority-ranked locator variants for display/export."""
    try:
        items = json.loads(variants_json or "[]")
    except (ValueError, TypeError):
        return "(no variants captured)"
    if not items:
        return "(no variants captured)"
    lines = []
    for v in items:
        tag = "✓ unique" if v.get("unique") is True else ("⚠ multiple matches" if v.get("unique") is False else "")
        lines.append(f"[{v.get('label', v.get('kind', '?'))}] {tag}")
        if v.get("pwCall"):
            lines.append(f"  Playwright JS : {v['pwCall']}")
        if v.get("pwCallPy"):
            lines.append(f"  Playwright PY : {v['pwCallPy']}")
        if v.get("css"):
            lines.append(f"  CSS           : {v['css']}")
        if v.get("xpath"):
            lines.append(f"  XPath         : {v['xpath']}")
        lines.append("")
    return "\n".join(lines)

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

        hint = ttk.Frame(self, style="Panel.TFrame")
        hint.pack(fill="x")
        tk.Label(hint,
                 text="⚡ After Launch, click the small orange bubble in the bottom-right corner "
                      "of the browser window to Start/Stop capturing — no need to come back here "
                      "until you want to export.",
                 bg=PANEL_BG, fg=ACCENT3, font=(MONO, 9), anchor="w",
                 padx=12, pady=4).pack(fill="x")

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
        cols = ("tag", "id", "text", "kind", "uniq", "locator")
        hdr = ttk.Frame(parent)
        hdr.pack(fill="x", pady=(0, 4))
        tk.Label(hdr, text="Captured Elements", bg=PANEL_BG, fg=ACCENT,
                 font=(MONO, 11, "bold")).pack(side="left")
        self.poll_btn = ttk.Button(hdr, text="⏵ Start Sync",
                                   style="Accent.TButton",
                                   command=self._toggle_poll)
        self.poll_btn.pack(side="right")

        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(frame, columns=cols, show="headings",
                                 selectmode="browse")
        headers = {"tag": "TAG", "id": "ID", "text": "TEXT", "kind": "LOCATOR KIND",
                   "uniq": "UNIQ", "locator": "PLAYWRIGHT / XPATH"}
        for col, w in zip(cols, (55, 100, 140, 100, 45, 320)):
            self.tree.heading(col, text=headers[col])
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
            ("Tag",         "detail_tag"),
            ("ID",          "detail_id"),
            ("Classes",     "detail_classes"),
            ("Text",        "detail_text"),
            ("Playwright JS", "detail_pw_js"),
            ("Playwright PY", "detail_pw_py"),
            ("XPath",       "detail_xpath"),
            ("CSS",         "detail_css"),
            ("Attrs",       "detail_attrs"),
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
        """Get the real XPath (not the display column) for the selected element."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select an element first.")
            return None
        idx = self.tree.index(selection[0])
        if idx >= len(self.records):
            return None
        return self.records[idx].get("xpath", "")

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
            self.after(0, self._start_sync)  # overlay bubble ready + background sync running, no click needed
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
        """Toggles whether THIS window keeps syncing captured elements into its
        table for CSV/TXT export. This is independent of the overlay bubble's own
        Start/Stop Capturing button — turning sync off here does NOT touch the
        browser overlay or clear anything captured there; it just pauses this
        window's background refresh."""
        if self._polling:
            self._polling = False
            if self._poll_id:
                self.after_cancel(self._poll_id)
                self._poll_id = None
            self.poll_btn.configure(text="⏵ Start Sync")
            self._set_status("● Sync paused — capture from the overlay still works, this table just won't update")
        else:
            self._start_sync()

    def _start_sync(self):
        """Make sure the overlay widget exists on the page and start silently
        draining captured elements into this window's table in the background.
        Safe to call repeatedly; does nothing if already running."""
        if self._polling:
            return
        self._polling = True
        self.session._inject()  # ensure the overlay bubble is present; never forces capturing on
        if hasattr(self, "poll_btn"):
            self.poll_btn.configure(text="⏹ Stop Sync")
        self._set_status("● Live — use the bubble in the browser (bottom-right) to Start/Stop capturing", ACCENT2)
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
            "xpath":     item.get("xpath", ""),        # always a real, clickable XPath
            "css":       item.get("css", ""),
            "kind":      item.get("kind", ""),         # testid / role / label / placeholder / text / id / ...
            "label":     item.get("label", ""),
            "unique":    item.get("unique", False),
            "pw_js":     item.get("pw_js", ""),         # e.g. getByRole('button', { name: 'Submit' })
            "pw_py":     item.get("pw_py", ""),         # e.g. get_by_role("button", name="Submit")
            "variants":  item.get("variants", "[]"),
            "attrs":     item.get("attrs", "{}"),
            "timestamp": item.get("timestamp", datetime.now().isoformat()),
        }
        self.records.append(record)
        tag = ("even" if len(self.records) % 2 == 0 else "odd",)
        uniq_mark = "✓" if record["unique"] else "⚠"
        self.tree.insert("", "end",
                         values=(record["tag"], record["id"][:20],
                                 record["text"][:40], record["kind"] or "?",
                                 uniq_mark,
                                 (record["pw_js"] or record["xpath"])[:70]),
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
        if "detail_pw_js" in self._detail_vars:
            self._detail_vars["detail_pw_js"].set(r.get("pw_js", ""))
        if "detail_pw_py" in self._detail_vars:
            self._detail_vars["detail_pw_py"].set(r.get("pw_py", ""))

        # Ranked locator variants (testid > role > label > placeholder > text > ... > absolute xpath)
        self.variants_text.configure(state="normal")
        self.variants_text.delete("1.0", "end")
        self.variants_text.insert("end", format_variants(r.get("variants", "[]")))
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
            
            fields = ["tag","id","classes","text","href","name","type","kind","unique",
                      "pw_js","pw_py","xpath","css","attrs","timestamp"]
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
                    f.write(f"  Best     : {r.get('label', '')} ({'unique' if r.get('unique') else 'not unique'})\n")
                    f.write(f"  PW JS    : {r.get('pw_js', '')}\n")
                    f.write(f"  PW PY    : {r.get('pw_py', '')}\n")
                    f.write(f"  XPath    : {r['xpath']}\n")
                    f.write(f"  CSS      : {r['css']}\n")
                    f.write("  All ranked variants:\n")
                    for line in format_variants(r.get("variants", "[]")).splitlines():
                        f.write(f"    {line}\n")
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
