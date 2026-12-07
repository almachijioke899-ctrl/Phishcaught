
/* =====================================
   PHISHCAUGHT — URL ANALYSIS ENGINE
===================================== */

const urlForm = document.getElementById("url-form");
const urlInput = document.getElementById("url-input");
const urlResults = document.getElementById("url-results");

const suspiciousShorteners = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy"
];

const suspiciousTerms = [
    "verify",
    "login",
    "account",
    "secure",
    "update",
    "password",
    "confirm",
    "banking"
];

function analyzeURL(rawURL) {
    const findings = [];

    let parsedURL;

    // Validate URL format
    try {
        parsedURL = new URL(rawURL);
    } catch {
        return {
            valid: false,
            findings: ["Please enter a valid URL, including its domain."]
        };
    }

    // Check protocol
    if (parsedURL.protocol !== "https:") {
        findings.push({
            title: "No HTTPS encryption",
            description:
                "This address does not use HTTPS. Avoid entering sensitive information unless you independently verify the website."
        });
    }

    // Check IP address usage
    const ipv4Pattern =
        /^(?:\d{1,3}\.){3}\d{1,3}$/;

    if (ipv4Pattern.test(parsedURL.hostname)) {
        findings.push({
            title: "IP address used as hostname",
            description:
                "The address uses a numerical IP instead of a conventional domain name. This is unusual for many public-facing websites."
        });
    }

    // Check URL shorteners
    if (suspiciousShorteners.includes(parsedURL.hostname.toLowerCase())) {
        findings.push({
            title: "URL shortener detected",
            description:
                "Shortened URLs hide their final destination. Verify the destination independently before opening them."
        });
    }

    // Check misleading @ character
    if (rawURL.includes("@")) {
        findings.push({
            title: "Unusual @ character",
            description:
                "The @ character can make a URL confusing because browsers interpret text before it as user information rather than the destination hostname."
        });
    }

    // Check suspicious keywords in the URL
    const fullURL = rawURL.toLowerCase();

    const matchedTerms = suspiciousTerms.filter(term =>
        fullURL.includes(term)
    );

    if (matchedTerms.length > 0) {
        findings.push({
            title: "Potentially sensitive keywords",
            description:
                "The URL contains terms often associated with account access or verification: " +
                matchedTerms.join(", ") +
                ". These words alone do not establish malicious intent."
        });
    }

    // Check for unusually long URLs
    if (rawURL.length > 120) {
        findings.push({
            title: "Unusually long URL",
            description:
                "This address is longer than expected. Long URLs can make it harder to inspect the actual destination."
        });
    }

    // Check for internationalized or punycode domains
    if (parsedURL.hostname.startsWith("xn--") ||
        parsedURL.hostname.includes(".xn--")) {
        findings.push({
            title: "Internationalized domain encoding",
            description:
                "This domain uses punycode encoding. Some internationalized domains can visually resemble other domains, so inspect them carefully."
        });
    }

    return {
        valid: true,
        hostname: parsedURL.hostname,
        findings
    };
}

// Display URL analysis

    
function displayURLResults(result) {
    // Clear previous results
    urlResults.replaceChildren();

    // Create elements safely
    const resultCard = document.createElement("div");

    if (!result.valid) {
        resultCard.className = "result-card warning";

        const warning = document.createElement("p");
        warning.className = "result-warning";
        warning.textContent = result.findings[0] || "Please enter a valid URL.";

        resultCard.appendChild(warning);
        urlResults.appendChild(resultCard);
        return;
    }

    if (result.findings.length === 0) {
        resultCard.className = "result-card safe";

        const heading = document.createElement("h3");
        heading.textContent = "No obvious warning signs detected";

        const description = document.createElement("p");
        description.textContent =
            "This URL passed the current basic checks. This does NOT mean the website is safe. No reputation or malware checks were performed.";

        resultCard.append(heading, description);
        urlResults.appendChild(resultCard);
        return;
    }

    resultCard.className = "result-card warning";

    const heading = document.createElement("h3");
    heading.textContent = "Potential Warning Sign(s)";

    const hostname = document.createElement("p");
    hostname.textContent = `Hostname: ${result.hostname}`;

    const count = document.createElement("p");
    count.textContent =
        `We identified ${result.findings.length} potential warning sign(s).`;

    resultCard.append(heading, hostname, count);

    result.findings.forEach((finding) => {
        const findingElement = document.createElement("div");
        findingElement.className = "finding";
        findingElement.textContent = finding;

        resultCard.appendChild(findingElement);
    });

    urlResults.appendChild(resultCard);
}


// URL form interaction
urlForm.addEventListener("submit", function(event) {
    event.preventDefault();

    const enteredURL = urlInput.value.trim();

    if (!enteredURL) {
        urlResults.textContent = "Please enter a URL to analyze.";
        return;
    }

    const result = analyzeURL(enteredURL);

    displayURLResults(result);
});


// ==========================================
// PHISHCAUGHT MESSAGE ANALYZER
// ==========================================


const messageForm = document.getElementById("message-form");
const messageInput = document.getElementById("message-input");
const messageResults = document.getElementById("message-results");
const messageCounter = document.getElementById("message-counter");

if (messageInput && messageCounter) {
    messageInput.addEventListener("input", () => {
        const currentLength = messageInput.value.length;

        messageCounter.textContent =
            `${currentLength} / 5000 characters`;

        if (currentLength >= 4500) {
            messageCounter.classList.add("limit-warning");
        } else {
            messageCounter.classList.remove("limit-warning");
        }
    });
}



// Common warning patterns
const messagePatterns = [
    {
        name: "Urgent language",
        pattern: /\b(urgent|immediately|act now|right away|within 24 hours)\b/i,
        description: "The message uses urgency to pressure the reader into acting quickly."
    },
    {
        name: "Sensitive information request",
        pattern: /\b(password|pin|one-time code|otp|bank details|card number)\b/i,
        description: "The message mentions sensitive information that should never be shared with unverified contacts."
    },
    
        {
    name: "Threatening language",
    pattern: /\b(account (may be )?suspended|account blocked|account closed|legal action)\b/i,
    description: "The message uses threatening language that may be intended to create fear."
    },
    {
        name: "Unexpected reward",
        pattern: /\b(you have won|winner|claim your prize|free gift|cash reward)\b/i,
        description: "Unexpected rewards can be used to attract attention and encourage risky actions."
    },
    {
        name: "Suspicious link",
        pattern: /https?:\/\/[^\s]+/i,
        description: "The message contains a link. Check its destination independently before interacting with it."
    },
    {
        name: "Impersonation language",
        pattern: /\b(support team|customer service|bank representative|official department)\b/i,
        description: "The sender may be presenting themselves as an organisation or authority."
    }
];

// Analyze message text

function analyzeMessage(message) {
    const findings = [];
    let totalScore = 0;

    const riskScores = {
        "Urgent language": 2,
        "Sensitive information request": 3,
        "Threatening language": 3,
        "Unexpected reward": 2,
        "Suspicious link": 2,
        "Impersonation language": 2
    };

    messagePatterns.forEach((item) => {
        if (item.pattern.test(message)) {
            findings.push({
                name: item.name,
                description: item.description,
                score: riskScores[item.name] || 0
            });

            totalScore += riskScores[item.name] || 0;
        }
    });

    let riskLevel = "Low";

    if (totalScore >= 5) {
        riskLevel = "High";
    } else if (totalScore >= 2) {
        riskLevel = "Moderate";
    }

    return {
        findings: findings,
        totalScore: totalScore,
        riskLevel: riskLevel
    };
}


// Safely escape text before inserting it into HTML
function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}


// Display analysis results

    function displayMessageResults(result) {
    if (result.findings.length === 0) {
        messageResults.innerHTML = `
            <div class="result-card safe">
                <h3>No obvious warning signs detected</h3>
                <p>
                    This message passed the current basic checks.
                    This does NOT guarantee that it is trustworthy.
                </p>
                <p><strong>Risk Level:</strong> Low</p>
                <p><strong>Risk Score:</strong> 0</p>
            </div>
        `;
        return;
    }

    const riskClass = result.riskLevel.toLowerCase();

    
    const findingsHTML = result.findings.map((finding) => `
    <div class="finding">
        <h4>${escapeHTML(finding.name)}</h4>
        <p>${escapeHTML(finding.description)}</p>
        <small>Risk points: ${Number(finding.score)}</small>
    </div>
    `).join("");


    messageResults.innerHTML = `
        <div class="result-card warning">
            <h3>Potential Warning Sign(s)</h3>

            <div class="risk-summary ${riskClass}">
                <h4>Risk Level: ${result.riskLevel}</h4>
                <p>Total Risk Score: ${result.totalScore}</p>
            </div>

            <p>We identified ${result.findings.length} potential warning sign(s).</p>

            ${findingsHTML}

            <p class="disclaimer">
                These are indicators, not proof of malicious intent.
                Verify unexpected messages through official channels.
            </p>
        </div>
    `;
}


// Handle message submission
if (messageForm) {
    messageForm.addEventListener("submit", (event) => {
        event.preventDefault();

        const message = messageInput.value.trim();

        if (!message) {
            messageResults.innerHTML = `
                <p class="error-message">
                    Please enter a message to analyze.
                </p>
            `;
            return;
        }

        const result = analyzeMessage(message);
        displayMessageResults(result);
    });
}
