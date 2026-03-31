# CyberWatch – Automated Attack Detection Using System Log Files

CyberWatch is a simple intrusion detection system developed using C programming. This project analyzes system log files to identify suspicious login activities and potential cyber attacks.

## 🔍 Project Overview

CyberWatch reads and processes login log entries containing details such as date, time, username, IP address, and login status. It then applies predefined security rules to detect abnormal patterns.

## ⚙️ Key Features

* 📄 Log File Reader (reads `.txt` files line by line)
* 🔎 String Parsing using `strtok()` and `sscanf()`
* 🚨 Detection of suspicious activities:

  * Brute-force attacks (3+ failed logins per user)
  * Repeated failures from same IP (network attack)
  * Logins at unusual times (before 5 AM / after 11 PM)
  * Unknown user access attempts
* 📊 Report generation (`security_report.txt`)
* ⚠️ Alert file generation for critical events
* 🖥️ Real-time console alerts

## 🧠 Technologies Used

* Language: C (ANSI C / C99)
* Concepts: Arrays, Structs, File Handling, String Processing
* Libraries: `stdio.h`, `stdlib.h`, `string.h`, `time.h`

## 🎯 Objectives

* Automate log analysis
* Detect abnormal login patterns
* Improve security monitoring efficiency
* Provide summarized reports and alerts

## ⚠️ Limitations

* Works on offline log files (not real-time)
* Detects only predefined attack patterns
* Requires updated user/IP lists

## 👥 Team

Developed by Group 06 – PST 11209 Structured Programming Project

---

💡 This project demonstrates how basic C programming concepts can be applied to solve real-world cybersecurity problems.
