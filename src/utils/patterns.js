const SECRET_PATTERNS = [
  {
    name: "AWS Access Key",
    regex: /AKIA[0-9A-Z]{16}/,
    severity: "critical",
    description: "AWS Access Key ID detected",
  },
  {
    name: "AWS Secret Key",
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}["']?/i,
    severity: "critical",
    description: "AWS Secret Access Key detected",
  },
  {
    name: "GitHub Token",
    regex: /ghp_[A-Za-z0-9_]{36}/,
    severity: "critical",
    description: "GitHub Personal Access Token detected",
  },
  {
    name: "GitHub OAuth Token",
    regex: /gho_[A-Za-z0-9_]{36}/,
    severity: "critical",
    description: "GitHub OAuth Token detected",
  },
  {
    name: "GitHub App Token",
    regex: /(?:ghs_|ghu_|ghc_)[A-Za-z0-9_]{36}/,
    severity: "critical",
    description: "GitHub App/Installation/User-to-Server Token detected",
  },
  {
    name: "Slack Token",
    regex: /xox[baprs]-[0-9a-zA-Z-]{10,}/,
    severity: "critical",
    description: "Slack Token detected",
  },
  {
    name: "Slack Webhook",
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[a-zA-Z0-9]+/,
    severity: "high",
    description: "Slack Webhook URL detected",
  },
  {
    name: "Google API Key",
    regex: /AIza[0-9A-Za-z\-_]{35}/,
    severity: "high",
    description: "Google API Key detected",
  },
  {
    name: "Google OAuth Token",
    regex: /ya29\.[0-9A-Za-z\-_]+/,
    severity: "high",
    description: "Google OAuth Access Token detected",
  },
  {
    name: "Heroku API Key",
    regex: /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}.*heroku/i,
    severity: "high",
    description: "Heroku API Key detected",
  },
  {
    name: "Stripe Secret Key",
    regex: /sk_live_[0-9a-zA-Z]{24}/,
    severity: "critical",
    description: "Stripe Live Secret Key detected",
  },
  {
    name: "Stripe Publishable Key",
    regex: /pk_live_[0-9a-zA-Z]{24}/,
    severity: "medium",
    description: "Stripe Live Publishable Key detected",
  },
  {
    name: "Private Key",
    regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/,
    severity: "critical",
    description: "Private key detected in source code",
  },
  {
    name: "JWT Secret",
    regex: /(?:jwt_secret|JWT_SECRET|jwtSecret)\s*[=:]\s*["'][^"']{8,}["']/i,
    severity: "high",
    description: "JWT Secret detected",
  },
  {
    name: "Database URL",
    regex: /(?:mongodb|postgres|mysql|redis):\/\/[^\s"']+/i,
    severity: "high",
    description: "Database connection URL with credentials detected",
  },
  {
    name: "Discord Token",
    regex: /(?:discord|DISCORD)[-_]?(?:token|TOKEN)\s*[=:]\s*["'][A-Za-z0-9._-]{50,}["']/,
    severity: "critical",
    description: "Discord Bot Token detected",
  },
  {
    name: "SendGrid API Key",
    regex: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/,
    severity: "high",
    description: "SendGrid API Key detected",
  },
  {
    name: "Twilio API Key",
    regex: /SK[A-Za-z0-9]{32}/,
    severity: "high",
    description: "Twilio API Key detected",
  },
  {
    name: "Generic Secret Assignment",
    regex: /(?:secret|password|passwd|token|api_key|apikey|access_key)\s*[=:]\s*["'][A-Za-z0-9!@#$%^&*()_+\-={}|[\]\\:;<>?,./]{8,}["']/i,
    severity: "medium",
    description: "Generic secret/credential assignment detected",
  },
];

module.exports = { SECRET_PATTERNS };
