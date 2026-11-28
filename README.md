# ORGFINANCE
### Organization Financial Management System

ORGFINANCE is a web-based financial management system designed to help organizations manage, monitor, and organize their financial activities efficiently, securely, and transparently.

---

## Project Overview

The ORGFINANCE system provides a centralized platform for managing organizational financial transactions, budgets, approvals, receipts, and financial reports.

It is designed to improve financial monitoring, accountability, and record management.

## Technologies Used

- PHP
- MySQL
- HTML5
- CSS3
- Apache Web Server

## System Features

### 1. User Authentication
- Secure user login and logout
- Session management
- Login attempt tracking
- Authentication and access control

### 2. Dashboard
- Financial overview
- Summary of transactions
- Budget monitoring
- System activity overview

### 3. User Management
- Add users
- Edit user information
- Deactivate user accounts
- Manage user access

### 4. Account Management
- User profile
- Account information
- Profile management

### 5. Budget Management
- Create and manage budgets
- Monitor budget allocations
- Track financial utilization

### 6. Transaction Management
- Add transactions
- Edit transactions
- View transaction records
- Monitor financial activities

### 7. Approval Management
- View pending approvals
- Approve transactions
- Reject transactions
- Review approval records

### 8. Receipt Management
- Upload receipts
- View receipts
- Download receipts

### 9. Categories Management
- Organize financial transaction categories

### 10. Financial Reports
- Generate financial reports
- Review financial records
- Monitor organizational expenses

### 11. Audit Logs
- Record important system activities
- Support accountability and monitoring

---

## Project Structure

```text
ORGFINANCE/
├── account/
│   └── profile.php
├── approvals/
│   ├── approve.php
│   ├── index.php
│   ├── reject.php
│   └── view.php
├── assets/
│   ├── css/
│   │   └── style.css
│   └── images/
│       └── orgfinance-logo.png
├── auth/
│   ├── login.php
│   ├── logout.php
│   └── setup.php
├── budgets/
│   └── index.php
├── categories/
│   └── index.php
├── config/
│   ├── app.php
│   └── database.php
├── database/
│   └── migrations/
│       ├── 001_create_users_table.sql
│       ├── 002_create_roles_table.sql
│       ├── 003_create_categories_table.sql
│       ├── 004_create_accounts_table.sql
│       ├── 005_create_budgets_table.sql
│       ├── 006_create_transactions_table.sql
│       ├── 007_create_approvals_table.sql
│       ├── 008_create_receipts_table.sql
│       ├── 009_create_audit_logs_table.sql
│       └── 010_create_login_attempts_table.sql
├── includes/
│   ├── audit_log.php
│   ├── auth.php
│   ├── csrf.php
│   ├── footer.php
│   ├── functions.php
│   ├── header.php
│   ├── session.php
│   ├── user_code.php
│   └── validation.php
├── logs/
├── profile/
│   └── index.php
├── receipts/
│   ├── download.php
│   ├── index.php
│   └── view.php
├── reports/
│   └── index.php
├── transactions/
│   ├── add.php
│   ├── edit.php
│   ├── index.php
│   └── view.php
├── uploads/
│   ├── profile/
│   └── receipts/
├── users/
│   ├── add.php
│   ├── deactivate.php
│   ├── edit.php
│   └── index.php
├── .gitignore
├── README.md
├── dashboard.php
└── index.php
```

## Database

The system uses MySQL as its database management system.

Database tables include:

- users
- roles
- categories
- accounts
- budgets
- transactions
- approvals
- receipts
- audit_logs
- login_attempts

Database migration files are located in:

`database/migrations/`

## Installation and Setup

### Requirements

- PHP 8.0 or newer (depending on application compatibility)
- MySQL or MariaDB
- Apache Web Server
- XAMPP or compatible hosting environment

### Local Installation

1. Clone or download this repository.
2. Place the project inside your local server directory.
3. Create a MySQL database.
4. Import the database migration files in numerical order.
5. Configure your database connection.
6. Configure the application settings.
7. Start Apache and MySQL.
8. Open the project in your browser.


## Security

ORGFINANCE incorporates security measures such as:

- Password protection
- Session management
- CSRF protection
- Input validation
- Login attempt tracking
- Audit logging
- Access control

## Deployment

The application is intended for deployment on PHP and MySQL-compatible hosting platforms, including InfinityFree, subject to hosting compatibility.

## Repository

**Project Name:** ORGFINANCE

**Repository:** ORGFINANCE

**Project Type:** Web-Based Financial Management System

**Status:** Under Development

## Developers

**Developer 1:** JIMBOY V. SABUNGAN

**Developer 2:** BONIFACIO II A. CARANDANG

**Developer 3:** JOHN HEZEKIEL Z. MALATAG

**Developer 4:** ANGEL D. TAMONDONG

---

© 2026 ORGFINANCE. All Rights Reserved.