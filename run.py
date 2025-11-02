"""
Alternative entry point for running the application
"""
from app import app, init_db
import os

if __name__ == '__main__':
    # Create uploads directory
    os.makedirs('uploads', exist_ok=True)
    # Initialize database
    with app.app_context():
        init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)

