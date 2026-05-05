from flask import Flask, render_template, redirect, url_for, flash, request, session
from models import db, User, Candle, Order, OrderItem, ContactMessage
from werkzeug.security import generate_password_hash, check_password_hash
from forms import RegisterForm, LoginForm, ContactForm, CandleForm
from functools import wraps
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)

# SECURITY PRACTICE 3: Session Management and CSRF Protection
app.config['SECRET_KEY'] = 'your-very-secret-key-change-this-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///candle_shop.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Enable secure session cookies
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True in production with HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Initialize CSRF Protection
csrf = CSRFProtect(app)

# Initialize extensions
db.init_app(app)


# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Admin required decorator
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        
        user = User.query.get(session['user_id'])
        if not user or not user.is_admin:
            flash('Admin access required.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# SECURITY PRACTICE 4: Secure Error Handling
@app.errorhandler(404)
def not_found_error(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template('500.html'), 500

# Routes
@app.route('/')
def index():
    # SECURITY PRACTICE 2: Use Parameterized Queries (SQLAlchemy ORM)
    candles = Candle.query.order_by(Candle.created_at.desc()).limit(6).all()
    return render_template('index.html', candles=candles)

@app.route('/register', methods=['GET', 'POST'])
def register():
    # SECURITY PRACTICE 1: Secure Input Handling
    form = RegisterForm()
    
    if form.validate_on_submit():
        # Check if email already exists
        existing_user = User.query.filter_by(email=form.email.data).first()
        if existing_user:
            flash('Email already registered. Please use a different email.', 'danger')
            return render_template('register.html', form=form)
        
        # SECURITY PRACTICE 5: Secure Password Storage
        hashed_password = generate_password_hash(form.password.data)
        
        new_user = User(
            name=form.name.data,
            email=form.email.data,
            phone=form.phone.data,
            password=hashed_password
        )
        
        db.session.add(new_user)
        db.session.commit()
        
        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    
    if form.validate_on_submit():
        # SECURITY PRACTICE 2: Parameterized Query
        user = User.query.filter_by(email=form.email.data).first()
        
        # SECURITY PRACTICE 5: Verify hashed password
        if user and check_password_hash(user.password, form.password.data):
            session['user_id'] = user.id
            session['user_name'] = user.name
            session['is_admin'] = user.is_admin
            session.permanent = True
            
            flash(f'Welcome back, {user.name}!', 'success')
            
            if user.is_admin:
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('index'))
        else:
            # SECURITY PRACTICE 4: Generic error message (no information disclosure)
            flash('Invalid credentials. Please try again.', 'danger')
    
    return render_template('login.html', form=form)

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))

@app.route('/shop')
def shop():
    candles = Candle.query.all()
    return render_template('shop.html', candles=candles)

@app.route('/candle/<int:id>')
def candle_detail(id):
    candle = Candle.query.get_or_404(id)
    return render_template('candle_detail.html', candle=candle)

@app.route('/contact', methods=['GET', 'POST'])
def contact():
    # SECURITY PRACTICE 1: Secure Input Handling with CSRF
    form = ContactForm()
    
    if form.validate_on_submit():
        message = ContactMessage(
            name=form.name.data,
            email=form.email.data,
            phone=form.phone.data,
            subject=form.subject.data,
            message=form.message.data
        )
        
        db.session.add(message)
        db.session.commit()
        
        flash('Thank you for contacting us! We will get back to you soon.', 'success')
        return redirect(url_for('contact'))
    
    return render_template('contact.html', form=form)

# ADMIN ROUTES
@app.route('/admin')
@admin_required
def admin_dashboard():
    total_candles = Candle.query.count()
    total_orders = Order.query.count()
    total_users = User.query.count()
    total_messages = ContactMessage.query.count()
    
    recent_orders = Order.query.order_by(Order.created_at.desc()).limit(5).all()
    
    return render_template('admin/dashboard.html', 
                         total_candles=total_candles,
                         total_orders=total_orders,
                         total_users=total_users,
                         total_messages=total_messages,
                         recent_orders=recent_orders)

@app.route('/admin/candles')
@admin_required
def admin_candles():
    candles = Candle.query.all()
    return render_template('admin/candles.html', candles=candles)

@app.route('/admin/candle/add', methods=['GET', 'POST'])
@admin_required
def admin_add_candle():
    form = CandleForm()
    
    if form.validate_on_submit():
        candle = Candle(
            name=form.name.data,
            description=form.description.data,
            price=form.price.data,
            scent=form.scent.data,
            size=form.size.data,
            stock=form.stock.data,
            image_url=form.image_url.data
        )
        
        db.session.add(candle)
        db.session.commit()
        
        flash('Candle added successfully!', 'success')
        return redirect(url_for('admin_candles'))
    
    return render_template('admin/add_candle.html', form=form)

@app.route('/admin/candle/edit/<int:id>', methods=['GET', 'POST'])
@admin_required
def admin_edit_candle(id):
    candle = Candle.query.get_or_404(id)
    form = CandleForm(obj=candle)
    
    if form.validate_on_submit():
        candle.name = form.name.data
        candle.description = form.description.data
        candle.price = form.price.data
        candle.scent = form.scent.data
        candle.size = form.size.data
        candle.stock = form.stock.data
        candle.image_url = form.image_url.data
        
        db.session.commit()
        
        flash('Candle updated successfully!', 'success')
        return redirect(url_for('admin_candles'))
    
    return render_template('admin/edit_candle.html', form=form, candle=candle)

@app.route('/admin/candle/delete/<int:id>')
@admin_required
def admin_delete_candle(id):
    candle = Candle.query.get_or_404(id)
    db.session.delete(candle)
    db.session.commit()
    
    flash('Candle deleted successfully!', 'success')
    return redirect(url_for('admin_candles'))

@app.route('/admin/orders')
@admin_required
def admin_orders():
    orders = Order.query.order_by(Order.created_at.desc()).all()
    return render_template('admin/orders.html', orders=orders)

@app.route('/admin/messages')
@admin_required
def admin_messages():
    messages = ContactMessage.query.order_by(ContactMessage.created_at.desc()).all()
    return render_template('admin/messages.html', messages=messages)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        
        # Create admin user if doesn't exist
        admin = User.query.filter_by(email='admin@candleshop.com').first()
        if not admin:
            hashed_password = generate_password_hash('admin123')
            admin = User(
                name='Admin',
                email='admin@candleshop.com',
                password=hashed_password,
                is_admin=True
            )
            db.session.add(admin)
            db.session.commit()
            print("Admin user created!")
            print("Email: admin@candleshop.com")
            print("Password: admin123")
    
    app.run(debug=True)