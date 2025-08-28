// Domain age and WHOIS checking module
class DomainChecker {
    constructor() {
        this.whoisCache = new Map();
        this.CACHE_DURATION = 24 * 60 * 60 * 1000; // 24 hours
    }

    async checkDomain(domain) {
        try {
            // Check cache first
            const cachedResult = this.whoisCache.get(domain);
            if (cachedResult && (Date.now() - cachedResult.timestamp) < this.CACHE_DURATION) {
                return cachedResult.result;
            }

            // Make API request to WHOIS service
            const response = await fetch(`http://localhost:8000/whois_endpoint.php`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                body: `domain=${encodeURIComponent(domain)}`
            });

            const data = await response.json();
            
            // Calculate domain age and risk score
            const result = this.analyzeDomainAge(data);
            
            // Cache the result
            this.whoisCache.set(domain, {
                result,
                timestamp: Date.now()
            });

            return result;
        } catch (error) {
            console.error('Domain check error:', error);
            return {
                status: 'UNKNOWN',
                confidence: 0.5,
                message: 'Could not verify domain age'
            };
        }
    }

    analyzeDomainAge(whoisData) {
        const creationDate = new Date(whoisData.creation_date);
        const now = new Date();
        const ageInDays = (now - creationDate) / (1000 * 60 * 60 * 24);

        // Domains less than 30 days old are considered very suspicious
        if (ageInDays < 30) {
            return {
                status: 'SUSPICIOUS',
                confidence: 0.9,
                message: 'Domain is very new (less than 30 days old)',
                age: ageInDays
            };
        }
        // Domains less than 180 days old are considered somewhat suspicious
        else if (ageInDays < 180) {
            return {
                status: 'SUSPICIOUS',
                confidence: 0.6,
                message: 'Domain is relatively new (less than 6 months old)',
                age: ageInDays
            };
        }
        // Domains over 1 year old are generally considered more trustworthy
        else {
            return {
                status: 'SAFE',
                confidence: 0.8,
                message: 'Domain is well-established',
                age: ageInDays
            };
        }
    }
} 