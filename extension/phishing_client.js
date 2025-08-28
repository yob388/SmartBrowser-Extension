/**
 * SmartSec Phishing Detection Client
 * JavaScript client for communicating with the phishing detection backend API
 */

class PhishingDetectorClient {
    constructor(baseUrl = 'http://localhost:5000') {
        this.baseUrl = baseUrl.replace(/\/$/, ''); // Remove trailing slash
        this.isConnected = false;
    }

    /**
     * Check if the backend API is healthy and accessible
     * @returns {Promise<Object>} Health status
     */
    async healthCheck() {
        try {
            const response = await fetch(`${this.baseUrl}/health`, {
                method: 'GET',
                headers: {
                    'Content-Type': 'application/json'
                }
            });

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            const data = await response.json();
            this.isConnected = data.status === 'healthy' && data.model_loaded;
            return data;
        } catch (error) {
            console.error('Health check failed:', error);
            this.isConnected = false;
            return {
                status: 'unhealthy',
                error: error.message,
                model_loaded: false
            };
        }
    }

    /**
     * Detect if a single URL is phishing
     * @param {string} url - The URL to check
     * @returns {Promise<Object>} Detection result
     */
    async detectUrl(url) {
        try {
            const response = await fetch(`${this.baseUrl}/detect`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ url: url })
            });

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            const result = await response.json();
            
            // Add client-side timestamp
            result.client_timestamp = new Date().toISOString();
            
            return result;
        } catch (error) {
            console.error('URL detection failed:', error);
            return {
                url: url,
                is_phishing: false,
                confidence: 0,
                risk_level: 'UNKNOWN',
                error: error.message,
                client_timestamp: new Date().toISOString()
            };
        }
    }

    /**
     * Detect multiple URLs at once
     * @param {Array<string>} urls - Array of URLs to check
     * @returns {Promise<Object>} Batch detection results
     */
    async detectUrls(urls) {
        try {
            const response = await fetch(`${this.baseUrl}/batch_detect`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ urls: urls })
            });

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            const result = await response.json();
            result.client_timestamp = new Date().toISOString();
            
            return result;
        } catch (error) {
            console.error('Batch detection failed:', error);
            return {
                results: [],
                total_processed: 0,
                error: error.message,
                client_timestamp: new Date().toISOString()
            };
        }
    }

    /**
     * Get API statistics
     * @returns {Promise<Object>} API stats
     */
    async getStats() {
        try {
            const response = await fetch(`${this.baseUrl}/stats`, {
                method: 'GET',
                headers: {
                    'Content-Type': 'application/json'
                }
            });

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            return await response.json();
        } catch (error) {
            console.error('Stats request failed:', error);
            return {
                error: error.message,
                service: 'SmartSec Phishing Detection API',
                version: 'unknown'
            };
        }
    }

    /**
     * Check if the client is connected to the backend
     * @returns {boolean}
     */
    isConnected() {
        return this.isConnected;
    }
}

/**
 * Extension-specific phishing detection functions
 */
class ExtensionPhishingDetector {
    constructor() {
        this.client = new PhishingDetectorClient();
        this.cache = new Map(); // Simple cache for recent results
        this.cacheTimeout = 5 * 60 * 1000; // 5 minutes
    }

    /**
     * Initialize the detector and check backend connectivity
     */
    async initialize() {
        console.log('Initializing SmartSec Phishing Detector...');
        
        const health = await this.client.healthCheck();
        
        if (health.status === 'healthy' && health.model_loaded) {
            console.log('✅ Phishing detector initialized successfully');
            return true;
        } else {
            console.error('❌ Failed to initialize phishing detector:', health);
            return false;
        }
    }

    /**
     * Check if a URL is phishing (with caching)
     * @param {string} url - URL to check
     * @param {boolean} forceRefresh - Force fresh check (skip cache)
     * @returns {Promise<Object>} Detection result
     */
    async checkUrl(url, forceRefresh = false) {
        // Check cache first
        if (!forceRefresh && this.cache.has(url)) {
            const cached = this.cache.get(url);
            if (Date.now() - cached.timestamp < this.cacheTimeout) {
                console.log('Using cached result for:', url);
                return cached.result;
            } else {
                this.cache.delete(url);
            }
        }

        // Perform detection
        const result = await this.client.detectUrl(url);
        
        // Cache the result
        this.cache.set(url, {
            result: result,
            timestamp: Date.now()
        });

        return result;
    }

    /**
     * Check current tab URL for phishing
     * @returns {Promise<Object>} Detection result
     */
    async checkCurrentTab() {
        try {
            const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
            if (tabs.length > 0) {
                const url = tabs[0].url;
                return await this.checkUrl(url);
            }
            throw new Error('No active tab found');
        } catch (error) {
            console.error('Error checking current tab:', error);
            return {
                error: error.message,
                is_phishing: false,
                confidence: 0
            };
        }
    }

    /**
     * Show phishing warning in the extension popup
     * @param {Object} result - Detection result
     */
    showWarning(result) {
        if (result.is_phishing) {
            const message = `⚠️ PHISHING DETECTED!\n\nURL: ${result.url}\nRisk Level: ${result.risk_level}\nConfidence: ${(result.confidence * 100).toFixed(1)}%`;
            
            // You can customize this based on your extension's UI
            if (typeof showNotification === 'function') {
                showNotification(message, 'warning');
            } else {
                alert(message);
            }
        }
    }

    /**
     * Log detection result for analytics
     * @param {Object} result - Detection result
     */
    logDetection(result) {
        const logEntry = {
            timestamp: new Date().toISOString(),
            url: result.url,
            is_phishing: result.is_phishing,
            confidence: result.confidence,
            risk_level: result.risk_level,
            user_agent: navigator.userAgent
        };

        // Store in extension storage or send to analytics
        if (chrome.storage && chrome.storage.local) {
            chrome.storage.local.get(['detection_logs'], (data) => {
                const logs = data.detection_logs || [];
                logs.push(logEntry);
                
                // Keep only last 100 entries
                if (logs.length > 100) {
                    logs.splice(0, logs.length - 100);
                }
                
                chrome.storage.local.set({ detection_logs: logs });
            });
        }

        console.log('Detection logged:', logEntry);
    }
}

// Export for use in other extension files
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { PhishingDetectorClient, ExtensionPhishingDetector };
} else {
    // Browser/extension environment
    window.PhishingDetectorClient = PhishingDetectorClient;
    window.ExtensionPhishingDetector = ExtensionPhishingDetector;
} 