# Python Suspicious Login Analyzer

## Project Overview
A Python-based security log monitoring tool that analyzes authentication events, identifies repeated failed login attempts by IP address, assigns severity levels, and generates a security report.

## Technologies Used
- Python
- Linux (Ubuntu)
- Regular Expressions
- File Handling

## Features
- Counts total, failed and successful login attempts.
- Groups authentication events by IP address.
- Identifies suspicious login activity using threshold-based rules.
- Assigns CRITICAL, WARNING and SAFE severity levels.
- Generates a text-based security report.

## Detection Logic
- 5 or more failed attempts: CRITICAL
- 3–4 failed attempts: WARNING
- Fewer than 3 failed attempts: SAFE
- 5 or more failed and successful attempts: HIGH LOGIN ACTIVITY

## Sample Test Results
- Total login attempts: 66
- Failed logins: 39
- Successful logins: 27
- Suspicious IP addresses identified: 2 CRITICAL and 1 WARNING

## How to Run

```bash
python3 analyzer.py
```

The program reads `security.log` and generates `security_report.txt`.

## Project Status
Completed – Beginner-level cybersecurity practice project.
