/**
 * Background Script Integration Example
 * Shows how to integrate the phishing detection client with your browser extension
 */

// Import the phishing detection client
// Make sure to include phishing_client.js in your manifest.json
// importScripts('phishing_client.js');

// Initialize the phishing detector
const phishingDetector = new ExtensionPhishingDetector();

// Initialize when extension loads
chrome.runtime.onStartup.addListener(async () => {
    console.log('Extension starting up...');
    await initializePhishingDetector();
});

chrome.runtime.onInstalled.addListener(async () => {
    console.log('Extension installed...');
    await initializePhishingDetector();
});

async function initializePhishingDetector() {
    const initialized = await phishingDetector.initialize();
    
    if (initialized) {
        console.log('✅ Phishing detector ready');
        // Set badge to show it's active
        chrome.action.setBadgeText({ text: 'ON' });
        chrome.action.setBadgeBackgroundColor({ color: '#4CAF50' });
    } else {
        console.log('❌ Phishing detector failed to initialize');
        chrome.action.setBadgeText({ text: 'OFF' });
        chrome.action.setBadgeBackgroundColor({ color: '#F44336' });
    }
}

// Listen for tab updates to check URLs
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        // Don't check chrome://, about://, or extension:// URLs
        if (tab.url.startsWith('http://') || tab.url.startsWith('https://')) {
            console.log('Checking URL:', tab.url);
            
            try {
                const result = await phishingDetector.checkUrl(tab.url);
                
                // Log the detection
                phishingDetector.logDetection(result);
                
                // Handle phishing detection
                if (result.is_phishing) {
                    handlePhishingDetection(tab, result);
                }
                
            } catch (error) {
                console.error('Error checking URL:', error);
            }
        }
    }
});

// Handle phishing detection
function handlePhishingDetection(tab, result) {
    console.log('🚨 PHISHING DETECTED:', result);
    
    // Update tab badge to show warning
    chrome.action.setBadgeText({ 
        text: '⚠️', 
        tabId: tab.id 
    });
    chrome.action.setBadgeBackgroundColor({ 
        color: '#FF9800', 
        tabId: tab.id 
    });
    
    // Show notification
    chrome.notifications.create({
        type: 'basic',
        iconUrl: 'icon.png',
        title: 'SmartSec Phishing Alert',
        message: `Potential phishing site detected!\nRisk Level: ${result.risk_level}\nConfidence: ${(result.confidence * 100).toFixed(1)}%`
    });
    
    // Store detection in storage
    chrome.storage.local.get(['phishing_detections'], (data) => {
        const detections = data.phishing_detections || [];
        detections.push({
            ...result,
            tabId: tab.id,
            timestamp: new Date().toISOString()
        });
        
        // Keep only last 50 detections
        if (detections.length > 50) {
            detections.splice(0, detections.length - 50);
        }
        
        chrome.storage.local.set({ phishing_detections: detections });
    });
}

// Listen for messages from popup or content scripts
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'checkUrl') {
        phishingDetector.checkUrl(request.url)
            .then(result => {
                sendResponse({ success: true, result: result });
            })
            .catch(error => {
                sendResponse({ success: false, error: error.message });
            });
        return true; // Keep message channel open for async response
    }
    
    if (request.action === 'checkCurrentTab') {
        phishingDetector.checkCurrentTab()
            .then(result => {
                sendResponse({ success: true, result: result });
            })
            .catch(error => {
                sendResponse({ success: false, error: error.message });
            });
        return true;
    }
    
    if (request.action === 'getStats') {
        phishingDetector.client.getStats()
            .then(stats => {
                sendResponse({ success: true, stats: stats });
            })
            .catch(error => {
                sendResponse({ success: false, error: error.message });
            });
        return true;
    }
});

// Context menu for manual URL checking
chrome.runtime.onInstalled.addListener(() => {
    chrome.contextMenus.create({
        id: 'checkUrlForPhishing',
        title: 'Check URL for Phishing',
        contexts: ['link']
    });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (info.menuItemId === 'checkUrlForPhishing') {
        const url = info.linkUrl;
        console.log('Manual check requested for:', url);
        
        try {
            const result = await phishingDetector.checkUrl(url);
            
            // Show result in a new tab or popup
            const resultText = `
                URL: ${result.url}
                Is Phishing: ${result.is_phishing ? 'YES' : 'NO'}
                Risk Level: ${result.risk_level}
                Confidence: ${(result.confidence * 100).toFixed(1)}%
                Safe Probability: ${(result.probabilities.safe * 100).toFixed(1)}%
                Phishing Probability: ${(result.probabilities.phishing * 100).toFixed(1)}%
            `;
            
            // You can customize how to show this result
            alert(resultText);
            
        } catch (error) {
            console.error('Error in manual check:', error);
            alert('Error checking URL: ' + error.message);
        }
    }
});

// Periodic health check
setInterval(async () => {
    const health = await phishingDetector.client.healthCheck();
    if (health.status !== 'healthy') {
        console.warn('Backend health check failed:', health);
        chrome.action.setBadgeText({ text: 'ERR' });
        chrome.action.setBadgeBackgroundColor({ color: '#F44336' });
    }
}, 60000); // Check every minute 