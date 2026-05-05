from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField, FloatField, IntegerField, SelectField
from wtforms.validators import DataRequired, Email, Length, Regexp, EqualTo, NumberRange, ValidationError
import re

# Custom validator to prevent SQL injection
def no_sql_keywords(form, field):
    sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER', 'EXEC', 'UNION', '--', ';', '/*', '*/', 'XOR']
    for keyword in sql_keywords:
        if keyword.lower() in field.data.lower():
            raise ValidationError(f'Invalid input: SQL keywords not allowed')

# Custom validator for XSS prevention
def no_html_tags(form, field):
    if re.search(r'<[^>]*>', field.data):
        raise ValidationError('HTML tags are not allowed')

class RegisterForm(FlaskForm):
    name = StringField('Full Name', validators=[
        DataRequired(message='Name is required'),
        Length(min=3, max=100, message='Name must be between 3 and 100 characters'),
        Regexp(r'^[A-Za-z\s]+$', message='Only letters and spaces allowed'),
        no_sql_keywords
    ])
    
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Invalid email address'),
        no_sql_keywords
    ])
    
    phone = StringField('Phone Number', validators=[
        Length(min=10, max=20, message='Phone must be between 10 and 20 digits'),
        Regexp(r'^[0-9\s\-\+\(\)]+$', message='Invalid phone number format')
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message='Password is required'),
        Length(min=8, message='Password must be at least 8 characters long')
    ])
    
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(message='Please confirm your password'),
        EqualTo('password', message='Passwords must match')
    ])

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Invalid email address'),
        no_sql_keywords
    ])
    
    password = PasswordField('Password', validators=[
        DataRequired(message='Password is required')
    ])

class ContactForm(FlaskForm):
    name = StringField('Your Name', validators=[
        DataRequired(message='Name is required'),
        Length(min=3, max=100),
        Regexp(r'^[A-Za-z\s]+$', message='Only letters and spaces allowed'),
        no_sql_keywords,
        no_html_tags
    ])
    
    email = StringField('Email', validators=[
        DataRequired(message='Email is required'),
        Email(message='Invalid email address'),
        no_sql_keywords
    ])
    
    phone = StringField('Phone Number', validators=[
        Length(max=20),
        Regexp(r'^[0-9\s\-\+\(\)]+$', message='Invalid phone number format')
    ])
    
    subject = StringField('Subject', validators=[
        DataRequired(message='Subject is required'),
        Length(min=5, max=200),
        no_sql_keywords,
        no_html_tags
    ])
    
    message = TextAreaField('Message', validators=[
        DataRequired(message='Message is required'),
        Length(min=10, max=1000),
        no_sql_keywords,
        no_html_tags
    ])

class CandleForm(FlaskForm):
    name = StringField('Candle Name', validators=[
        DataRequired(message='Candle name is required'),
        Length(min=3, max=100),
        no_sql_keywords,
        no_html_tags
    ])
    
    description = TextAreaField('Description', validators=[
        DataRequired(message='Description is required'),
        Length(min=10, max=500),
        no_sql_keywords,
        no_html_tags
    ])
    
    price = FloatField('Price ($)', validators=[
        DataRequired(message='Price is required'),
        NumberRange(min=0.01, message='Price must be greater than 0')
    ])
    
    scent = StringField('Scent', validators=[
        DataRequired(message='Scent is required'),
        Length(min=2, max=50),
        Regexp(r'^[A-Za-z\s]+$', message='Only letters and spaces allowed'),
        no_sql_keywords
    ])
    
    size = SelectField('Size', choices=[
        ('Small', 'Small (4 oz)'),
        ('Medium', 'Medium (8 oz)'),
        ('Large', 'Large (16 oz)')
    ], validators=[DataRequired(message='Size is required')])
    
    stock = IntegerField('Stock Quantity', validators=[
        DataRequired(message='Stock quantity is required'),
        NumberRange(min=0, message='Stock cannot be negative')
    ])
    
    image_url = StringField('Image URL', validators=[
        Length(max=200)
    ])