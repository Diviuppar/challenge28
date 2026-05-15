# SecureVault CTF Challenge

Welcome to the **SecureVault** CTF Challenge! This repository contains a complete Android-based Capture The Flag (CTF) challenge focused on Mobile Reverse Engineering and identifying insecure coding practices, specifically hardcoded secrets.

## Overview
- **Challenge Name:** SecureVault
- **Category:** Mobile / Reverse Engineering
- **Difficulty:** Easy
- **Points:** 75
- **Goal:** Find the hidden flag inside the APK.
- **Flag Format:** `CTF{...}`

## Context
The "SecureVault" application is a faux password manager claiming to not store sensitive data locally. However, as with many insecurely developed applications, the developers have hardcoded sensitive information directly into the application's resources. Your job is to extract it!

## Repository Structure
- `challenge/`: Contains the target APK (`SecureVault.apk`) and challenge description for the participants.
- `solution/`: Contains the writeup and scripts required to solve the challenge.
- `source/`: Contains the original Android project source code used to build the challenge.
- `CTF_Report.md` / `CTF_Report.pdf`: Detailed documentation on how the challenge was created and the full walkthrough.
- `build_apk.py`: Script used for building the APK.
- `convert_pdf.py`: Script to generate the PDF report.

## How to Play
1. Navigate to the `challenge` folder and download `SecureVault.apk`.
2. Analyze the APK using tools like `apktool`, `jadx`, or even basic unix string extraction commands.
3. Locate the hardcoded flag.

> **Spoiler Warning**: If you are trying to solve this challenge, **do not** look at the `solution/`, `source/`, or the `CTF_Report` files until you have successfully found the flag!

## Educational Objective
This CTF serves as a practical demonstration of why developers must **never** hardcode passwords, API keys, or secret flags into client-side code. Compiled strings are easily extractable via basic reverse engineering methodologies.
