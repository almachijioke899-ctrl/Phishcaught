# Phishcaught

**A browser-based educational tool for identifying warning signs in suspicious URLs and messages.**

## Overview

Phishcaught is a lightweight cybersecurity awareness project designed to help users recognise common indicators of phishing attempts.

It analyses URLs and suspicious messages using predefined detection rules and provides explanations of the warning signs identified.

## Features

### URL Analyzer

- Checks for non-HTTPS connections.
- Identifies IP-address-based hostnames.
- Detects recognised URL shorteners.
- Checks for suspicious URL patterns.
- Flags potentially misleading or unusually long URLs.
- Identifies punycode hostnames.

### Message Analyzer

- Detects urgency-related language.
- Identifies requests for sensitive information.
- Flags threatening language.
- Detects unexpected reward claims.
- Identifies suspicious links.
- Recognises possible impersonation language.

### Additional Features

- Risk scoring system.
- Low, Moderate and High risk classifications.
- Explanations of detected warning signs.
- Character counter for message analysis.
- Responsive interface.

## Technologies Used

- HTML5
- CSS3
- JavaScript (Vanilla JavaScript)

## Project Structure

```text
phishcaught/
├── css/
│   └── style.css
├── js/
│   └── script.js
├── index.html
└── README.md
```

## Running the Project Locally

1. Download or clone the project repository.
2. Open the project folder in Visual Studio Code.
3. Open `index.html` using Live Server, or open the file directly in a browser.
4. Explore the URL and message analysis tools.

## Security and Privacy Considerations

The current version performs its analysis locally in the browser.

- URLs are analysed structurally; the tool does not visit them.
- Messages are checked against predefined patterns.
- No external threat-intelligence API is currently integrated.
- No backend analysis service is currently used.

## Limitations

Phishcaught is an educational project, not a professional antivirus or threat-detection platform.

- Its detection rules are heuristic-based.
- Results may include false positives or false negatives.
- A low-risk result does not guarantee that a URL or message is safe.
- HTTPS does not automatically mean a website is trustworthy.
- The application does not perform malware scanning, domain reputation checks, or redirect analysis.

## Disclaimer

Phishcaught is intended for cybersecurity education and awareness. It should not be used as the sole basis for making security decisions.

## Future Improvements

- Enhanced URL analysis.
- More advanced message detection rules.
- Improved accessibility.
- Additional cybersecurity awareness features.
- Optional integration with reputable threat-intelligence services.
