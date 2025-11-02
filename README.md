# Secure FinTech Application

A secure savings and lending platform developed for CY4053 - Cybersecurity for FinTech (Assignment 2).

## Features

### Financial Features
- **Savings Plans**: Choose from short-term (1-12 months), medium-term (1-10 years), and long-term (10-30 years) savings plans
- **Lending Plans**: Apply for loans with varying terms and competitive interest rates
- **Transaction Management**: View and track all your savings and lending transactions

### Security Features
- **User Authentication**: Secure login/registration with bcrypt password hashing
- **Password Validation**: Strong password requirements (8+ chars, uppercase, lowercase, digit, special character)
- **Input Validation**: SQL injection and XSS protection through input sanitization
- **Session Management**: Secure session handling with logout functionality
- **Account Lockout**: Protection against brute force attacks (5 failed attempts = 30 min lockout)
- **Data Encryption**: Fernet symmetric encryption for sensitive transaction data
- **Audit Logging**: Comprehensive activity logging for all user actions
- **File Upload Validation**: Restricted file types to prevent malicious uploads
- **Error Handling**: Secure error messages without information leakage

## Installation

1. **Clone or download the repository**

2. **Create a virtual environment** (recommended):
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**:
```bash
pip install -r requirements.txt
```

4. **Run the application**:
```bash
python app.py
```

5. **Access the application**:
   - Open your browser and navigate to `http://localhost:5000`

## Usage

### First Time Setup
1. Register a new account with a strong password
2. Login to access the dashboard
3. Browse available savings and lending plans
4. Create savings plans or apply for loans

### Security Testing
The application is designed for manual cybersecurity testing with the following testable features:

1. **Input Validation Tests**: SQL injection, XSS, special characters
2. **Password Strength Tests**: Weak passwords, password matching
3. **Authentication Tests**: Failed login attempts, account lockout
4. **Session Tests**: Unauthorized access, session expiry, logout
5. **Data Protection Tests**: Encrypted storage, data confidentiality
6. **File Upload Tests**: File type validation, size limits
7. **Error Handling Tests**: Information leakage prevention

## Plan Details

### Savings Plans
- **Short Term**: 1-12 months, 3.5% interest rate, $100 minimum
- **Medium Term**: 1-10 years, 5.5% interest rate, $500 minimum
- **Long Term**: 10-30 years, 8.0% interest rate, $1000 minimum

### Lending Plans
- **Short Term**: 1-12 months, 6.5% interest rate, $500-$50,000
- **Medium Term**: 1-10 years, 9.0% interest rate, $1,000-$200,000
- **Long Term**: 10-30 years, 12.0% interest rate, $5,000-$500,000

## File Structure

```
fintech_app/
├── app.py                 # Main Flask application
├── requirements.txt       # Python dependencies
├── README.md             # This file
├── templates/            # HTML templates
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── savings.html
│   ├── lending.html
│   ├── transactions.html
│   ├── profile.html
│   ├── encrypt_decrypt.html
│   ├── upload.html
│   ├── audit_logs.html
│   └── error.html
├── uploads/              # Uploaded files directory (created on first run)
├── fintech.db            # SQLite database (created on first run)
├── key.key               # Encryption key (created on first run)
└── audit.log             # Audit log file (created on first run)
```

## Security Implementations

### Password Security
- Passwords are hashed using bcrypt with salt
- Strong password validation enforced during registration
- Password change requires current password verification

### Input Security
- All user inputs are sanitized to prevent SQL injection
- HTML escaping prevents XSS attacks
- Dangerous patterns are filtered from inputs

### Session Security
- Sessions use secure random secret keys
- Login required decorator protects sensitive routes
- Proper session cleanup on logout

### Data Security
- Sensitive transaction data is encrypted using Fernet
- Database stores hashed passwords, not plaintext
- Audit logs track all security-relevant actions

### File Upload Security
- Only allowed file types can be uploaded
- File size limits prevent resource exhaustion
- Secure filename generation prevents path traversal

## Manual Testing Checklist

Refer to the test case documentation table for 20+ manual security tests including:
1. SQL Injection testing
2. Password strength validation
3. XSS protection
4. Unauthorized access attempts
5. Session management
6. Account lockout mechanisms
7. Data encryption verification
8. File upload validation
9. Error handling
10. And more...

## Notes

- **Development Mode**: The app runs in debug mode for development. For production, set `debug=False`
- **Database**: Uses SQLite for simplicity. For production, consider PostgreSQL or MySQL
- **Encryption Key**: The key.key file should be kept secure and not committed to version control in production
- **Session Secret**: Generated randomly on each run. For production, use a fixed, secure secret key

## License

This project is developed for educational purposes as part of CY4053 Assignment 2.

## Author

Developed for BSFT - 7th Semester (Fall 2025)
Instructor: Dr. Usama Arshad

