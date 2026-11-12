Spot the Fake
AI-powered phishing and fraud detection

Spot the Fake is a web application and browser extension that helps users identify suspicious URLs and potentially fraudulent websites. It combines URL-based machine-learning analysis with backend threat-intelligence and page-analysis workflows to assess risk before a user proceeds to a suspicious destination.

The project is built as a full-stack application:
- Frontend: React, TypeScript, and Vite
- Backend: Python and FastAPI
- Machine learning: Scikit-learn-based URL classification
- Browser extension: Chrome Manifest V3
- Database: MongoDB
Features
URL risk analysis
- Extracts URL and domain characteristics for phishing detection.
- Uses a trained machine-learning model to estimate whether a URL is suspicious.
- Returns a risk assessment through the backend API.
- Supports pre-navigation checks through the browser extension.
The URL feature pipeline includes characteristics such as URL length, domain length, IP-address usage, subdomain count, obfuscation patterns, special-character ratios, and HTTPS usage.
Website and page analysis
- Provides backend workflows for analysing submitted pages.
- Combines available page and URL signals to support risk assessment.
- Exposes analysis results through FastAPI endpoints.
Browser extension
- Checks destinations before navigation.
- Uses the backend precheck API to assess URLs.
- Can apply browser-side blocking/redirect rules for high-risk destinations.
- Includes extension settings for configuring the backend API URL.
- Keeps protection and diagnostic behaviour within the extension's declared permissions.
Security and privacy
- Uses backend-managed configuration for sensitive values.
- Avoids placing private service credentials in frontend VITE_* variables.
- Includes authentication and CSRF protections in the web application.
- Minimises URL information in development diagnostics; sensitive URL components should not be written to logs.
Detection results are risk estimates, not a guarantee that a website is safe or malicious. Users should treat unexpected links with caution even when a scan does not flag them.

Technology stack
Area	Technologies
Frontend	React, TypeScript, Vite
Backend	Python, FastAPI, Uvicorn
Machine learning	Scikit-learn, pandas, NumPy
Browser extension	Chrome Extensions Manifest V3, JavaScript
Database	MongoDB
Deployment	Vercel (frontend/API proxy), Render (backend)


Project structure
The repository is organised into the main application, backend service, browser extension, and Vercel API proxy.
Spot_the_Fake/
├── api/                    # Vercel API proxy
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routes
│   │   ├── core/            # Application configuration and security
│   │   ├── models/          # Model and data definitions
│   │   └── services/        # Analysis and supporting services
│   ├── ml/                  # Machine-learning code and model assets
│   ├── tests/               # Backend tests
│   └── requirements.txt
├── extension/               # Chrome Manifest V3 extension
│   └── tests/               # Extension tests
├── src/                     # React frontend
├── package.json
├── vercel.json
└── README.md
Some folders may contain additional modules as development continues.
Getting started
Prerequisites
- Node.js 20 or later (Node.js 24 is used for the Vercel proxy runtime).
- npm.
- Python 3.11 recommended.
- MongoDB connection for features that require persistent application data.
1. Clone the repository
git clone https://github.com/roshanyadav26/Spot_the_Fake.git
cd Spot_the_Fake
2. Install frontend dependencies
npm install
3. Configure the backend
Create a local environment file using the example:
cd backend
If the repository includes an .env.example, copy it to .env and fill in the required local values. Keep .env private and never commit it.

Install backend dependencies:
python -m venv .venv
Activate the virtual environment:

Windows PowerShell
.venv\Scripts\Activate.ps1
macOS / Linux
source .venv/bin/activate
Then install dependencies:
pip install -r requirements.txt
Start the backend from the backend directory:
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
The API health endpoint is available at:
http://127.0.0.1:8000/health
4. Start the frontend
Open a second terminal in the repository root:
npm run dev
For local development, configure VITE_API_BASE_URL only if the frontend needs to call a backend running at a different local origin. The usual local FastAPI URL is http://localhost:8000.

Do not put private API keys, database credentials, signing keys, or other secrets in VITE_* variables. Vite embeds those values into browser-accessible frontend code.
Browser extension setup
1. Start the FastAPI backend.
2. Open Chrome and navigate to chrome://extensions.
3. Enable Developer mode.
4. Select Load unpacked.
5. Choose the repository's extension folder.
6. Open the extension's Options page and configure the backend API URL if it differs from the default.
7. Visit a test URL and check the extension's response.
The extension's account sign-in is currently disabled in the Options interface. Use the available anonymous scanning and local protection functionality.

For unpacked development installs, the Options page may show a developer integration check. Follow the instructions displayed there and inspect the extension service-worker console at chrome://extensions if troubleshooting is needed.
Available scripts
Run these commands from the repository root:
# Start the Vite development server
npm run dev

# Create a production frontend build
npm run build

# Preview the production build locally
npm run preview

# Run frontend linting
npm run lint

# Run extension tests
npm test
Run backend tests from the repository root:
python -m unittest discover -s backend/tests -v
If dependencies are already locked, use npm ci instead of npm install to install the exact versions recorded in package-lock.json.
Deployment
The current deployment architecture uses:
- Vercel for the Vite frontend and same-origin /api proxy.
- Render for the FastAPI backend.
- MongoDB Atlas for persistent database storage.
Backend on Render
Configure a Render Web Service with:
Setting	Value
Root directory	backend
Build command	pip install -r requirements.txt
Start command	uvicorn app.main:app --host 0.0.0.0 --port $PORT
Health check path	/health


Set the required backend environment variables in Render using the names documented in backend/.env.example. Typical production configuration includes the MongoDB connection string, database name, authentication signing key, application environment, and exact allowed frontend origins.

Use a strong randomly generated signing key. Keep all secrets in the Render environment settings, not in source control.
Frontend on Vercel
Configure the Vercel project with:
Setting	Value
Framework	Vite
Build command	npm run build
Output directory	dist
Root directory	Repository root


Production frontend API requests use the same-origin /api route handled by the Vercel proxy. Do not configure a production VITE_API_BASE_URL unless the deployment architecture has deliberately been changed.

Set the backend CORS allowlist to the exact deployed frontend origin. Do not use a wildcard origin when credentials are enabled.

After deployment, verify the frontend, API health route, authentication flow, URL analysis, and extension behaviour in the actual production environment. A successful local build does not by itself confirm that production authentication or proxy routing is working.
Responsible use
- Do not rely on a single scan as proof that a website is safe.
- Avoid submitting private, confidential, or personally identifying URLs unless you understand how the application processes them.
- Use the tool as an additional security signal alongside browser protections and established security practices.
- Report incorrect classifications so the detection pipeline can be improved.
Current scope and limitations
Spot the Fake is actively developed. The implemented functionality should be distinguished from proposed future work. This README intentionally does not claim unverified capabilities such as APK malware analysis, live traffic monitoring, a multi-model TensorFlow.js ensemble, or specific detection-accuracy percentages.

Some planned areas may include broader scam-message analysis, richer visual impersonation checks, additional threat-intelligence sources, and expanded evaluation. These should be documented as implemented only after they are available in the codebase and tested.
Contributing
Contributions and suggestions are welcome. Before opening a pull request:
1. Keep changes focused and document new configuration.
2. Do not commit .env files, credentials, datasets, generated caches, or private user data.
3. Run the relevant frontend, backend, and extension tests.
4. Describe what was changed and how it was tested.
License
No open-source license is specified here. Unless a license is added to the repository, the project should not be assumed to permit reuse, redistribution, or modification under an open-source license.
