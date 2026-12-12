# Web Security Auditor

A security-first, SaaS-ready web security assessment project for authorized targets. The goal is to identify observable configuration weaknesses and explain findings using evidence, confidence, severity, and actionable remediation.

## Development status

Early development (v0.1.0). The FastAPI health endpoint, React/TypeScript starter, and initial backend unit test are implemented. The scanning engine is not yet implemented. Do not use this version as a security assessment tool or expose the backend as a public scanning service.

## Planned MVP

- SSRF-resistant HTTP transport, DNS validation, IP pinning, and redirect validation
- HTTP security headers, HTTPS redirection, TLS certificates, CSP, cookies, and CORS configuration assessment
- Evidence-based findings, transparent configuration scoring, and assessment coverage
- Interactive results and JSON export
- Controlled lab fixtures, automated tests, Docker support, and CI

Future releases may add assessment history, asset management, domain verification, and scheduled monitoring.

## Architecture

The project uses a modular monolith: FastAPI handles the API, a separate Python scanning engine will collect and evaluate observations, and React renders the results. Network access will be centralized behind a security boundary; rules will evaluate collected observations without making their own requests.

```text
backend/app/
  api/          API routes
  core/         Scan orchestration and models
  security/     Target validation and secure transport
  collectors/   HTTP and TLS observations
  rules/        Security checks
  scoring/      Configuration score and coverage
  reporting/    Structured reports
backend/tests/  Automated tests
frontend/       React + TypeScript + Vite
docs/           Project specifications
```

## Local development

Prerequisites: Git, uv, Python 3.12 (managed by uv), and a Node.js version supported by the pinned Vite release. PycURL may require system libcurl and TLS development libraries if a compatible wheel is unavailable.

Clone the repository:

```bash
git clone https://github.com/Khelvinad/Web-Security-Auditor.git
cd Web-Security-Auditor
```

Backend (terminal 1):

```bash
cd backend
uv python install 3.12
uv sync --locked
uv run uvicorn app.main:app --reload
```

- Health: http://127.0.0.1:8000/api/v1/health
- OpenAPI docs: http://127.0.0.1:8000/docs

Frontend (terminal 2, from the repository root):

```bash
cd frontend
npm ci
npm run dev
```

Open the local URL printed by Vite (typically http://localhost:5173). The starter frontend is not yet connected to a scanning API.

## Quality checks

From `backend/`:

```bash
uv lock --check
uv run --locked python -m pytest -v
uv run --locked ruff check .
```

From `frontend/`:

```bash
npm run lint
npm run build
```

## Documentation

- [Technical specification](docs/technical-spec.md)

## Responsible use and limitations

Only assess systems that you own or have explicit authorization to test. The intended MVP is non-destructive and local-first, with an operator-controlled target allowlist. Configuration observations do not prove exploitability or establish that a website is secure. The planned protections have not yet been implemented or validated.
