// Debug: Confirm background script is loaded
console.log("SmartSec background.js loaded");

// Background script for real-time URL monitoring
let currentSettings = null;

// Load settings
async function loadSettings() {
    const settings = await chrome.storage.sync.get('settings');
    currentSettings = settings.settings || {
        securityLevel: 'high',
        features: {
            sslCheck: true,
            domainAgeCheck: true,
            contentAnalysis: true,
            realtimeMonitoring: true
        },
        notifications: {
            blockNotifications: true,
            threatDetails: true
        },
        whitelist: []
    };
}

// Listen for settings changes
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    console.log("Received message in background (settings):", message);
    if (message.type === 'settingsUpdated') {
        loadSettings();
    }
});

// Add message listener for popup safety checks
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    console.log("Received message in background (safety check):", message);
    if (message.type === 'CHECK_URL_SAFETY' && message.url) {
        initializeAndCheck(message.url).then(result => {
            sendResponse(result);
        });
        // Indicate async response
        return true;
    }
});

// Initialize settings
async function initializeAndCheck(url) {
    await loadSettings();
    return await checkUrlSafety(url);
}

loadSettings();

// Cache for URL check results
const urlCache = new Map();
const CACHE_DURATION = 5 * 60 * 1000; // 5 minutes

// Trusted domains list
const TRUSTED_DOMAINS = [
    'google.com',
    'www.google.com',
    'github.com',
    'www.github.com',
    'microsoft.com',
    'www.microsoft.com',
    'apple.com',
    'www.apple.com',
    'amazon.com',
    'www.amazon.com',
    'facebook.com',
    'www.facebook.com',
    'twitter.com',
    'www.twitter.com',
    'linkedin.com',
    'www.linkedin.com',
    'instagram.com',
    'www.instagram.com',
    'youtube.com',
    'www.youtube.com'
];

// Enhanced URL analysis
async function analyzeUrl(url) {
    const urlObj = new URL(url);
    const domain = urlObj.hostname.toLowerCase();
    
    // Debug: Log current settings and trusted domains
    console.log('Trusted domain check:', { domain, whitelist: currentSettings.whitelist, TRUSTED_DOMAINS });
    // Check if domain or any of its parent domains are in whitelist or trusted domains
    let currentDomain = domain;
    while (currentDomain) {
        if (currentSettings.whitelist.includes(currentDomain) || TRUSTED_DOMAINS.includes(currentDomain)) {
            console.log('Domain is trusted:', currentDomain);
            return {
                status: 'SAFE',
                confidence: 1,
                message: 'Domain is trusted'
            };
        }
        // Remove leftmost subdomain
        const parts = currentDomain.split('.');
        if (parts.length > 2) {
            parts.shift();
            currentDomain = parts.join('.');
        } else {
            break;
        }
    }

    let analysisResults = [];
    
    if (currentSettings.features.sslCheck) {
        // Check SSL/HTTPS
        const isHttps = urlObj.protocol === 'https:';
        analysisResults.push({
            check: 'SSL',
            result: isHttps ? 'SAFE' : 'SUSPICIOUS',
            confidence: isHttps ? 0.8 : 0.6
        });
    }

    // Get API analysis
    try {
        const response = await fetch('http://localhost:5000/predict', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ url: url })
        });
        
        const apiResult = await response.json();
        // The new API returns 'label': 'safe' or 'phishing'
        analysisResults.push({
            check: 'ML_API',
            result: apiResult.label === 'phishing' ? 'PHISHING' : 'SAFE',
            confidence: 1,
            message: apiResult.label === 'phishing' ? 'This site has been identified as phishing.' : 'This site appears to be safe.'
        });
    } catch (error) {
        console.error('ML API Error:', error);
        
        // Fallback to simple endpoint if ML endpoint fails
        try {
            const fallbackResponse = await fetch('http://localhost:8000/simple_endpoint.php', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                body: 'url=' + encodeURIComponent(url)
            });
            
            const fallbackResult = await fallbackResponse.json();
            analysisResults.push({
                check: 'FALLBACK_API',
                result: fallbackResult.status,
                confidence: fallbackResult.confidence,
                message: fallbackResult.message
            });
        } catch (fallbackError) {
            console.error('Fallback API Error:', fallbackError);
        }
    }

    // Aggregate results based on security level
    const threatLevel = calculateThreatLevel(analysisResults);
    return determineOverallStatus(threatLevel);
}

function calculateThreatLevel(results) {
    let threatScore = 0;
    let totalWeight = 0;

    results.forEach(result => {
        let weight = 1;
        if (result.check === 'ML_API') weight = 3; // ML results weighted most heavily
        else if (result.check === 'FALLBACK_API') weight = 2; // Fallback API weighted more than basic checks

        if (result.result === 'PHISHING') {
            threatScore += weight * result.confidence;
        } else if (result.result === 'SUSPICIOUS') {
            threatScore += weight * (result.confidence * 0.5);
        }
        totalWeight += weight;
    });

    return threatScore / totalWeight;
}

function determineOverallStatus(threatLevel) {
    const thresholds = {
        high: 0.3,    // More sensitive
        medium: 0.5,  // Moderate
        low: 0.7      // Less sensitive
    };

    const threshold = thresholds[currentSettings.securityLevel];
    
    if (threatLevel >= threshold) {
        return {
            status: 'PHISHING',
            confidence: threatLevel,
            message: 'This site shows signs of being malicious'
        };
    } else if (threatLevel >= threshold * 0.7) {
        return {
            status: 'SUSPICIOUS',
            confidence: threatLevel,
            message: 'This site shows some suspicious characteristics'
        };
    } else {
        return {
            status: 'SAFE',
            confidence: 1 - threatLevel,
            message: 'This site appears to be safe'
        };
    }
}

// Main URL check function
async function checkUrlSafety(url) {
    // Skip analysis for trusted protocols
    const trustedProtocols = ['chrome:', 'chrome-extension:', 'about:'];
    const urlObj = new URL(url);
    if (trustedProtocols.includes(urlObj.protocol)) {
        return { status: 'SAFE', confidence: 1, message: 'Trusted protocol' };
    }

    // Check cache first
    const cachedResult = urlCache.get(url);
    if (cachedResult && (Date.now() - cachedResult.timestamp) < CACHE_DURATION) {
        return cachedResult.result;
    }

    // Perform analysis
    const result = await analyzeUrl(url);
    
    // Cache the result
    urlCache.set(url, {
        result,
        timestamp: Date.now()
    });

    // Show notification if enabled
    if (currentSettings.notifications.blockNotifications && result.status === 'PHISHING') {
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icon.png',
            title: 'Security Warning',
            message: result.message
        });
    }

    return result;
}

// Monitor navigation events
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId === 0 && currentSettings.features.realtimeMonitoring) {
        try {
            const response = await checkUrlSafety(details.url);
            if (response.status === 'PHISHING') {
                // Show warning and block navigation
                chrome.tabs.update(details.tabId, {
                    url: chrome.runtime.getURL('warning.html') + '?blocked=' + encodeURIComponent(details.url)
                });
            }
        } catch (error) {
            console.error('Error checking URL:', error);
        }
    }
});

// Ensure all entry points use initializeAndCheck
// Example: expose initializeAndCheck for popup or content script
// window.initializeAndCheck = initializeAndCheck; // REMOVED: 'window' is not available in service workers 