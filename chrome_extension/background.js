/**
 * XPath Hunter Pro — Background Service Worker
 * Relays messages between content scripts and popup.
 */

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'ELEMENT_CAPTURED') {
    // Relay to popup if it's open
    chrome.runtime.sendMessage(msg).catch(() => {});
  }
  return false;
});
