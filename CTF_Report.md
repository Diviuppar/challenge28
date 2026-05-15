# SecureVault CTF Challenge Report

## 1. Overview
**Challenge Name:** SecureVault
**Category:** Mobile / Reverse Engineering
**Difficulty:** Easy
**Points:** 75
**Goal:** Find the hidden flag inside the APK.
**Flag Format:** `CTF{...}`

The "SecureVault" application is a faux password manager claiming to not store sensitive data locally. However, as with many insecurely developed applications, the developers have hardcoded sensitive information directly into the application's resources. 

---

## 2. How This CTF Was Created (Step-by-Step)

The CTF is meant to simulate a common vulnerability where developers inadvertently embed sensitive keys or flags in the string resources of an Android app. 

### Step 1: Setting up the Android Project
An Android project named "SecureVault" was created with a basic `MainActivity.java` and a user interface layout to mimic a login screen.

### Step 2: Designing the Interface
The layout `activity_main.xml` (not explicitly shown but inferred) contains two `EditText` fields (for username and password) and a `Button` to perform the login.

### Step 3: Hardcoding Secrets
Inside the `res/values/strings.xml` file, the creator defined the following hidden strings, ignoring standard security practices:
```xml
<string name="flag">CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}</string>
<string name="api_key">sk_live_9a8b7c6d5e4f3g2h1i0j_FAKE</string>
<string name="db_password">sup3r_s3cr3t_db_p4ssw0rd!</string>
<string name="admin_password">Adm1n@SecureVault2024</string>
```

### Step 4: Implementing "Insecure" Authentication
In `MainActivity.java`, the application loads these hardcoded strings at runtime using `getString(R.string.admin_password)` and stores them in memory. The login function merely compares the user's input with the string `admin` and the hardcoded `admin_password`. 

### Step 5: Compiling the APK
The project was built into `SecureVault.apk`. During this compilation phase, Android processes the `strings.xml` file and packs it into a binary resource file named `resources.arsc` inside the APK.

---

## 3. Walkthrough / Roadmap to Crack

To retrieve the hidden flag, you can take two approaches: a quick heuristic method using standard Unix tools, or a proper reverse-engineering methodology.

### Approach 1: The Quick Extraction (Strings Analysis)
Since the flag is hardcoded as a plain string inside the `resources.arsc` binary, it can be extracted without even fully decompiling the app.
1. Download the `SecureVault.apk` file.
2. Run the `strings` command and filter the output for the known flag format `CTF{`:
   ```bash
   strings SecureVault.apk | grep "CTF"
   ```
3. The output will immediately reveal the flag:
   `CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}`

### Approach 2: Proper Decompilation (Using Apktool)
If the string had been slightly obfuscated or split, `strings` might not catch it. Proper decompilation reconstructs the original `strings.xml` file.
1. Use `apktool` to decompile the APK:
   ```bash
   apktool d SecureVault.apk -o extracted_apk
   ```
   *(This decodes the binary `resources.arsc` back into readable XML format).*
2. Navigate into the decompiled directory:
   ```bash
   cd extracted_apk/res/values
   ```
3. Open `strings.xml` in any text editor.
4. Search for the word `flag` or `CTF`. You will find the flag stored plainly on line 11:
   ```xml
   <string name="flag">CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}</string>
   ```

## 4. Conclusion
This CTF demonstrates why developers must **never** hardcode passwords, API keys, or secret flags into client-side code. compiled strings are easily extractable via basic reverse engineering tools like Apktool or simply by running `strings` on the APK package.
