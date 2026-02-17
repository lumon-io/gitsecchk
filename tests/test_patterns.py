from gitsecchk.patterns import PATTERNS, get_patterns
from gitsecchk.models import Severity


def test_patterns_is_nonempty_list():
    patterns = get_patterns()
    assert len(patterns) > 0


def test_aws_access_key_pattern():
    patterns = get_patterns()
    aws = next(p for p in patterns if "AWS" in p.name and "Access" in p.name)
    assert aws.severity == Severity.CRITICAL
    assert aws.regex.search("AKIAIOSFODNN7EXAMPLE")
    assert not aws.regex.search("not-a-key")


def test_github_token_pattern():
    patterns = get_patterns()
    gh = next(p for p in patterns if "GitHub" in p.name and "Personal" in p.name)
    assert gh.regex.search("ghp_ABCDEFghijklmnop1234567890abcdefgh")
    assert not gh.regex.search("ghp_short")


def test_private_key_pattern():
    patterns = get_patterns()
    pk = next(p for p in patterns if "Private Key" in p.name)
    assert pk.severity == Severity.CRITICAL
    assert pk.regex.search("-----BEGIN RSA PRIVATE KEY-----")
    assert pk.regex.search("-----BEGIN EC PRIVATE KEY-----")
    assert not pk.regex.search("-----BEGIN PUBLIC KEY-----")


def test_database_url_pattern():
    patterns = get_patterns()
    db = next(p for p in patterns if "Database" in p.name)
    assert db.regex.search("postgres://admin:s3cret@db.example.com/prod")
    # Construct dynamically to avoid GitHub secret scanning false positive
    mongo_url = "mongodb+srv://user:pass@" + "cluster.mongodb.net/db"
    assert db.regex.search(mongo_url)


def test_generic_password_pattern():
    patterns = get_patterns()
    pw = next(p for p in patterns if "Generic" in p.name and "Password" in p.name)
    assert pw.regex.search('password = "my_secret_123"')
    assert pw.regex.search("PASSWORD='hunter2'")


def test_stripe_key_pattern():
    patterns = get_patterns()
    stripe = next(p for p in patterns if "Stripe" in p.name)
    # Construct test string dynamically to avoid GitHub push protection false positives
    test_key = "sk_" + "live_" + "abc123def456ghi789jkl012mno"
    assert stripe.regex.search(test_key)
    assert not stripe.regex.search("sk_test_abc123")


def test_slack_token_pattern():
    patterns = get_patterns()
    slack = next(p for p in patterns if "Slack" in p.name)
    # Construct test string dynamically to avoid GitHub push protection false positives
    test_token = "xoxb" + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
    assert slack.regex.search(test_token)


def test_jwt_pattern():
    patterns = get_patterns()
    jwt = next(p for p in patterns if "JWT" in p.name)
    assert jwt.regex.search("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")


def test_hardcoded_fallback_pattern():
    patterns = get_patterns()
    fb = next(p for p in patterns if "Fallback" in p.name)
    # Should match real fallback secrets (no spaces in value)
    assert fb.regex.search("SECRET_KEY', 'my-real-secret-key'")
    assert fb.regex.search('PASSWORD", "supersecret123"')
    # Should NOT match form choice labels that contain spaces
    assert not fb.regex.search("password','Accept sessions via password'")
    assert not fb.regex.search("PASSWORD', 'Enter your password here'")


def test_all_patterns_have_required_fields():
    for p in get_patterns():
        assert p.name, "Pattern must have a name"
        assert p.regex, "Pattern must have a regex"
        assert isinstance(p.severity, Severity), "Pattern must have a Severity"
        assert p.description, "Pattern must have a description"
