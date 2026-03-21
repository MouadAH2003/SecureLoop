# SecureLoop — Setup Guide

## Prerequisites

| Requirement | Version | Purpose |
|------------|---------|---------|
| Python | 3.11+ | Backend tools and tests |
| Node.js | 18+ | Demo vulnerable app |
| npm | 9+ | Demo app dependencies |
| Git | 2.30+ | Version control |
| GitLab Account | — | With Duo Agent Platform access |

## Step 1: Clone the Repository

```bash
git clone https://gitlab.com/gitlab-ai-hackathon/participants/15196806.git
cd 15196806
```

## Step 2: Install Python Dependencies

```bash
# Create a virtual environment (recommended)
python -m venv .venv

# Activate it
# Linux/macOS:
source .venv/bin/activate
# Windows:
.venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Step 3: Configure Environment Variables

Create a `.env` file in the project root (or set these as environment variables):

```bash
# Required
GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxxxxxx   # Personal access token with 'api' scope
GITLAB_URL=https://gitlab.com              # Your GitLab instance URL
GITLAB_PROJECT_ID=12345678                 # Target project numeric ID

# Optional
LOG_LEVEL=INFO
```

### Getting a GitLab Personal Access Token

1. Go to **GitLab → Preferences → Access Tokens**
2. Create a new token with the `api` scope
3. Copy the token value — you won't see it again

### Finding Your Project ID

1. Go to your GitLab project
2. The project ID is displayed on the project settings page, or in the URL bar

## Step 4: Set Up the Demo Vulnerable App

```bash
cd demo/vulnerable_app
npm install
node app.js
# App runs on http://localhost:3000
```

Verify it's working:
```bash
curl http://localhost:3000/users?id=1
# Should return: {"id":1,"username":"alice","email":"alice@example.com","role":"admin"}
```

## Step 5: Enable GitLab SAST

Add this to your project's `.gitlab-ci.yml`:

```yaml
include:
  - template: Security/SAST.gitlab-ci.yml
  - template: Security/Dependency-Scanning.gitlab-ci.yml

stages:
  - test

sast:
  stage: test
```

## Step 6: Deploy Agents

1. Push the repository to GitLab (in the AI Hackathon group)
2. Navigate to **Settings → Duo Agent Platform**
3. Register each agent from the `agents/` directory
4. Register the flow from `flows/secureloop_flow.yaml`
5. Enable the trigger for `security_finding_created`

## Step 7: Run Tests

```bash
pytest tests/ -v
```

## Step 8: Trigger the Flow

1. Push the demo vulnerable app to the GitLab project
2. The SAST pipeline will run and detect vulnerabilities
3. SecureLoop agents will fire automatically
4. Check the project's Merge Requests for auto-generated fixes

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `GITLAB_TOKEN` error | Verify your token has `api` scope and hasn't expired |
| Agents not triggering | Check that the Duo Agent Platform is enabled for your project |
| SAST not running | Ensure `.gitlab-ci.yml` includes the SAST template |
| Tests failing | Run `pip install -r requirements.txt` to ensure all deps are installed |
