# Quick Setup Guide

## Step-by-Step Installation

1. **Navigate to the project directory**:
```bash
cd fintech_app
```

2. **Create and activate a virtual environment**:
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/Mac
python3 -m venv venv
source venv/bin/activate
```

3. **Install dependencies**:
```bash
pip install -r requirements.txt
```

4. **Run the application**:
```bash
python app.py
```

5. **Open your browser and go to**:
```
http://localhost:5000
```

## First Use

1. Click on **Register** to create a new account
2. Fill in the registration form with:
   - Username
   - Email (must be valid format)
   - Password (must meet strength requirements)
   - Confirm password (must match)
3. After registration, login with your credentials
4. Explore the dashboard and try creating savings or lending plans

## Testing Features

### For Manual Security Testing:

1. **Login Page**: Test SQL injection ('OR 1=1--), weak passwords, etc.
2. **Registration**: Test duplicate usernames, password mismatch, email validation
3. **Dashboard**: Try accessing without login (should redirect)
4. **Forms**: Test XSS (<script> tags), special characters, long inputs
5. **File Upload**: Try uploading .exe files (should be rejected)
6. **Session**: Logout and try accessing dashboard directly
7. **Account Lockout**: Try 5 failed login attempts
8. **Encryption**: Use the encrypt/decrypt tool
9. **Audit Logs**: Check the audit logs page after performing actions

## Troubleshooting

### Port Already in Use
If port 5000 is already in use, edit `app.py` and change:
```python
app.run(debug=True, host='0.0.0.0', port=5000)
```
to use a different port (e.g., 5001, 8080).

### Database Issues
If you encounter database errors, delete `fintech.db` and restart the application. It will create a fresh database.

### Missing Dependencies
If you get import errors, ensure all dependencies are installed:
```bash
pip install --upgrade -r requirements.txt
```

## Default Test Account

After first run, you can register a test account:
- Username: testuser
- Email: test@example.com
- Password: Test123!@# (meets all requirements)

## Notes

- The application runs in debug mode for development
- Database is SQLite (stored as `fintech.db`)
- Uploads are stored in the `uploads/` directory
- Audit logs are in `audit.log`
- Encryption key is in `key.key` (keep this secure!)

