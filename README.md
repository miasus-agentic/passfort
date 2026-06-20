# 🔐 passfort

**Password Strength Analyzer & Generator** — A fast, zero-dependency CLI tool for analyzing password security and generating cryptographically strong passwords.

## Features

- **Analyze** password strength with entropy calculation, pattern detection, and crack time estimates
- **Generate** secure passwords with customizable character sets and length
- **Batch mode** for generating multiple passwords with statistics
- **Pattern detection** — catches common passwords, keyboard patterns, sequential chars
- **No dependencies** — pure Python 3.6+ standard library only
- **Colorful output** with visual strength bars

## Installation

```bash
# Clone and use directly
git clone https://github.com/miasus-agentic/passfort.git
cd passfort

# Or copy to PATH
cp passfort.py /usr/local/bin/passfort
chmod +x /usr/local/bin/passfort
```

## Usage

### Analyze a password

```bash
python passfort.py analyze "MyP@ssw0rd!"
```

### Generate a password

```bash
python passfort.py generate -l 20 --analyze
```

### Batch generation with stats

```bash
python passfort.py batch -n 100 -l 24 --show
```

### Analyze from file

```bash
python passfort.py analyze -f passwords.txt -v
```

## Commands

| Command    | Description                              |
|------------|------------------------------------------|
| `analyze`  | Analyze password strength and patterns   |
| `generate` | Generate secure password(s)              |
| `batch`    | Batch generate with entropy statistics   |

## Generate Options

| Flag              | Description                          |
|-------------------|--------------------------------------|
| `-l, --length`    | Password length (default: 16)        |
| `-n, --count`     | Number of passwords to generate      |
| `--no-uppercase`  | Exclude uppercase letters            |
| `--no-lowercase`  | Exclude lowercase letters            |
| `--no-digits`     | Exclude digits                       |
| `--no-special`    | Exclude special characters           |
| `--no-ambiguous`  | Exclude ambiguous chars (I,l,1,O,0) |
| `--exclude`       | Additional chars to exclude          |
| `--analyze`       | Also analyze generated password      |

## Analyze Options

| Flag              | Description                          |
|-------------------|--------------------------------------|
| `-f, --file`      | Read passwords from file             |
| `-v, --verbose`   | Show detailed entropy breakdown      |

## How Strength is Scored

The score (0-100) considers:

- **Length** — up to 30 points (longer is stronger)
- **Character variety** — up to 30 points (mixed case, digits, symbols)
- **Entropy** — up to 25 points (Shannon entropy in bits)
- **Uniqueness** — up to 15 points (ratio of unique characters)
- **Pattern penalties** — -15 per weak pattern detected

## Crack Time Estimates

Assumes 10 billion guesses/second (modern GPU cluster). Times are average-case (half the keyspace).

| Entropy   | Approximate Crack Time     |
|-----------|----------------------------|
| < 30 bits | Instant                    |
| 40 bits   | ~3 minutes                 |
| 50 bits   | ~13 hours                  |
| 60 bits   | ~185 thousand years        |
| 70 bits   | ~190 million years         |
| 80+ bits  | Billion+ years             |

## Security Notes

- Uses `secrets` module (CSPRNG) for all random generation
- No network calls — everything runs locally
- Passwords are never stored or logged
- Batch stats use memory-efficient streaming

## License

MIT
