 
# 🛡️ ScamShield AI
### Don't Just Detect Scams. Understand the Threat.

**An intelligent, multi-layered cybersecurity platform that investigates suspicious messages, exposes malicious URLs, and turns scattered threat signals into one explainable security assessment.**

<p align="center">
  <strong>One message. Multiple threats. One intelligent investigation.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/AI-Powered-7C3AED?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Cybersecurity-Threat%20Intelligence-DC2626?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Python-FastAPI-2563EB?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Database-PostgreSQL-336791?style=for-the-badge" />
</p>

---

## 🚨 The Problem: Scams Don't Arrive One at a Time

A suspicious message rarely contains just one warning sign.

It might look like a delivery notification, a banking alert, a job offer, or an urgent account verification request. Hidden inside could be a phishing URL, a suspicious domain, or language designed to manipulate the recipient.

Traditional detection tools often approach these threats separately:

- Spam filters inspect message content.
- URL scanners inspect links.
- Reputation services check known malicious domains.
- Security dashboards present isolated results.

**But what happens when all these signals appear in the same message?**

That's the problem ScamShield AI is designed to address.

## ⚡ Introducing ScamShield AI

ScamShield AI is an integrated threat detection and investigation platform that brings multiple security layers into one scanning experience.

Paste an SMS, email, or suspicious message. The platform analyzes the message, extracts embedded URLs, evaluates suspicious links, checks available threat intelligence, and combines the evidence into a consolidated risk assessment.

Instead of simply returning *Spam* or *Not Spam*, ScamShield AI aims to answer three more useful questions:

1. **What looks suspicious?**
2. **Why does it look suspicious?**
3. **What evidence supports the final risk assessment?**

---

## 🔥 What Makes ScamShield Different?

### 01. Combined Smart Scanner
**One input. Multiple detection engines.**

Analyze an entire message instead of manually checking its text and links separately.

- Detects suspicious message content.
- Extracts URLs embedded in the message.
- Evaluates each extracted URL using the URL detection pipeline.
- Consolidates the results into a single assessment.
- Presents evidence at both message and URL levels.

### 02. Multi-Model SMS Intelligence
**Different models. A comparative detection approach.**

ScamShield incorporates multiple machine learning approaches for SMS spam detection:

| Model | Approach |
|---|---|
| Linear SVM | Traditional machine learning |
| BiLSTM | Deep learning with sequential context |
| DistilBERT | Transformer-based language understanding |

The platform uses the existing trained models without requiring users to interact with separate detection tools.

### 03. Machine Learning-Based URL Detection
**Look beyond the visible link.**

The URL detection engine uses a trained Random Forest classifier and a structured set of URL features to identify potentially malicious links.

It evaluates URL characteristics rather than relying exclusively on whether a URL appears in a known blocklist.

### 04. Threat Intelligence Integration
**Known threats deserve more than a guess.**

ScamShield incorporates threat-intelligence sources such as:

- URLhaus
- OpenPhish
- PhishTank

The objective is to supplement machine learning predictions with known-threat intelligence and fast URL lookups.

### 05. Agentic URL Investigation
**Detection is only the beginning. Investigation adds context.**

ScamShield includes an investigation layer designed to gather additional information about suspicious URLs.

Depending on availability, it can investigate:

- DNS records
- TLS certificate information
- Domain registration information (RDAP)
- External reputation signals
- Threat-intelligence evidence

The investigation is designed around bounded checks and evidence collection, rather than unrestricted autonomous browsing.

### 06. Hybrid Decision Engine
**AI should support security decisions, not make them blindly.**

ScamShield combines deterministic security checks with optional Gemini-assisted analysis for ambiguous cases.

Its decision architecture prioritizes verified security evidence. An LLM is not intended to independently declare a URL safe or override verified malicious evidence.

The result is a more transparent approach to interpreting conflicting signals.

---

## 💡 Novelty: What's Actually New Here?

The novelty is not simply using machine learning to classify spam. Individual spam classifiers and URL scanners already exist.

**The differentiator is the integration of detection, investigation, evidence reconciliation, and consolidated risk assessment into one workflow.**

| Conventional approach | ScamShield AI |
|---|---|
| Scans message text separately | Analyzes the complete message |
| Requires separate URL checks | Automatically extracts and evaluates embedded URLs |
| Relies on one detection technique | Combines multiple model-based and intelligence signals |
| Often returns a simple classification | Builds an evidence-oriented risk assessment |
| Treats detection as the endpoint | Adds a dedicated URL investigation layer |
| Provides isolated results | Consolidates findings into one security workflow |

### The Core USP

> **ScamShield AI doesn't just ask whether a message is suspicious. It investigates the message, examines its links, correlates available threat evidence, and explains the resulting risk.**

This integrated workflow is the central product proposition.

---

## 🧠 Under the Hood: How It Works

```mermaid
flowchart TD
    A["SMS / Email / Suspicious Message"] --> B["Combined Smart Scanner"]
    B --> C["Message Analysis"]
    B --> D["URL Extraction"]
    C --> E["SMS Detection Models"]
    D --> F["URL ML Detection"]
    D --> G["Threat Intelligence Lookup"]
    D --> H["Agentic URL Investigation"]
    E --> I["Evidence Reconciliation"]
    F --> I
    G --> I
    H --> I
    I --> J["Hybrid Decision Engine"]
    J --> K["Consolidated Risk Assessment"]
    K --> L["Scan History & Analytics"]
```

---

## 📊 Model Performance

Performance results from the evaluated model runs:

### SMS Detection — DistilBERT

| Metric | Result |
|---|---:|
| Test Accuracy | 99% |
| Spam Precision | 0.99 |
| Spam Recall | 0.94 |
| Spam F1-score | 0.96 |
| Test Average Precision | 0.9837 |
| Test Samples | 776 |

### URL Phishing Detection — Random Forest

| Metric | Result |
|---|---:|
| Accuracy | 99.658% |
| Precision | 99.87% |
| Recall | 99.339% |
| F1-score | 99.604% |
| ROC-AUC | 0.99795 |
| PR-AUC | 0.99846 |

*These are results from specific evaluation runs and datasets, not a guarantee of real-world detection performance. Model predictions should be interpreted alongside investigation evidence.*

---

## 🖥️ Product Capabilities

| Capability | Description |
|---|---|
| Combined scanning | Analyze messages and embedded URLs together |
| SMS detection | SVM, BiLSTM and DistilBERT |
| URL detection | Random Forest-based classification |
| Threat intelligence | External malicious URL feeds |
| URL investigation | DNS, TLS, RDAP and reputation checks |
| Hybrid analysis | Deterministic checks with optional Gemini assistance |
| User authentication | Secure authentication and role-based access |
| Scan history | PostgreSQL-backed persistence |
| Analytics dashboard | Security insights and scan statistics |
| PDF reports | Exportable scan reports |
| Admin dashboard | Administrative monitoring and controls |

---

## 🔐 Security Is Part of the Architecture

Security software should take its own security seriously.

ScamShield AI incorporates:

- Argon2 password hashing.
- JWT-based authentication.
- User and administrator roles.
- User-specific scan history.
- PostgreSQL-backed persistence.
- Bounded investigation operations.
- Evidence-prioritized decision logic.

**Security note:** The public demo is intended for demonstration purposes, not as a production security service. Do not submit real credentials, private messages, or sensitive personal information.

---

## 🛠️ Technology Stack

| Layer | Technologies |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Machine Learning | Scikit-learn, TensorFlow/Keras, Transformers |
| Database | PostgreSQL |
| Authentication | JWT, Argon2 |
| Threat Intelligence | URLhaus, OpenPhish, PhishTank |
| Investigation | DNS, TLS, RDAP |
| AI Assistance | Gemini |
| Data Processing | Pandas, NumPy |

---

## 🚀 Run Locally

### Prerequisites

- Python installed
- PostgreSQL configured and running
- Project environment variables configured
- Project dependencies installed

### Setup

```bash
git clone https://github.com/kjuhi-18/SCAMSHIELD-AI.git
cd SCAMSHIELD-AI
```

Create and activate a virtual environment:

```bash
python -m venv .venv
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure your environment variables using the project's `.env.example` as a reference. Set up the PostgreSQL database and required credentials.

Start the application using the included single-URL launcher:

```text
START_SCAMSHIELD_SINGLE_URL.bat
```

The launcher starts the backend, frontend/API reverse proxy, and a Cloudflare Quick Tunnel for a shareable demonstration URL.

**Note:** The Quick Tunnel URL is temporary. Keep your computer, database, and application services running while the demo is being accessed. Never commit `.env` files or credentials to GitHub.

---



## 🎯 The Bigger Vision

Scams are evolving. Detection systems need to evolve beyond isolated classifiers.

The long-term vision for ScamShield AI is to build a unified security layer that helps people understand suspicious digital communication before they interact with it.

Not another spam filter.

Not another URL checker.

**A unified message-to-threat investigation platform.**

---

## 👨‍💻 Built By

**Kunal Jhindal**

B.Tech — Artificial Intelligence & Machine Learning  
Symbiosis Institute of Technology, Pune

Interested in Machine Learning, Data Science, and building practical AI-powered systems.

- GitHub: [@kjuhi-18](https://github.com/kjuhi-18)
- Portfolio: [kunaljhindal.vercel.app](https://kunaljhindal.vercel.app/)

---

<p align="center">
  <strong>SCAMSHIELD AI</strong><br/>
  <em>Detect smarter. Investigate deeper. Stay safer.</em>
</p>
