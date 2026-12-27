from functools import wraps
import bcrypt

from django.shortcuts import render, redirect
from django.contrib import messages
from django.utils import timezone
from django.db import IntegrityError, transaction

from .models import Login


# HOME PAGE
def home(request):
    return render(request, 'home.html')


# CUSTOMER SIGNUP
def signup(request):

    if request.method == 'POST':

        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        phone = request.POST.get('phone', '').strip()
        password = request.POST.get('password', '')
        confirm_password = request.POST.get('confirm_password', '')

        # Check required fields
        if not full_name or not email or not phone or not password or not confirm_password:
            messages.error(request, 'Please fill in all required fields.')
            return render(request, 'signup.html')

        # Check password confirmation
        if password != confirm_password:
            messages.error(request, 'Passwords do not match.')
            return render(request, 'signup.html')

        # Check duplicate email
        if Login.objects.filter(email=email).exists():
            messages.error(request, 'Email already registered. Please use another email.')
            return render(request, 'signup.html')

        # Check duplicate phone
        if Login.objects.filter(phone=phone).exists():
            messages.error(request, 'Phone number already registered. Please use another phone number.')
            return render(request, 'signup.html')

        # Hash password
        hashed_password = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        ).decode('utf-8')

        # Create customer
        try:
            with transaction.atomic():

                Login.objects.create(
                    full_name=full_name,
                    email=email,
                    phone=phone,
                    password_hash=hashed_password,
                    role='customer',
                    status='active',
                    created_at=timezone.now()
                )

        except IntegrityError:

            # Handle duplicate database entries
            if Login.objects.filter(email=email).exists():
                messages.error(request, 'Email already registered. Please use another email.')

            elif Login.objects.filter(phone=phone).exists():
                messages.error(request, 'Phone number already registered. Please use another phone number.')

            else:
                messages.error(request, 'Registration failed. Please try again.')

            return render(request, 'signup.html')

        messages.success(request, 'Signup successful. Please login.')
        return redirect('login')

    return render(request, 'signup.html')


# LOGIN
def login_view(request):

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()
        password = request.POST.get('password', '')
        selected_role = request.POST.get('role', '')

        if not email or not password:
            messages.error(request, 'Please enter email and password.')
            return render(request, 'login.html', {'selected_role': selected_role})

        if selected_role not in {'customer', 'bank', 'admin'}:
            messages.error(request, 'Please select a valid account type.')
            return render(request, 'login.html', {'selected_role': selected_role})

        user = Login.objects.filter(email=email).first()

        if user is None:
            messages.error(request, 'Invalid email or password.')
            return render(request, 'login.html', {'selected_role': selected_role})

        try:
            password_valid = bcrypt.checkpw(
                password.encode('utf-8'),
                user.password_hash.encode('utf-8')
            )
        except (ValueError, TypeError):
            password_valid = False

        if not password_valid:
            messages.error(request, 'Invalid email or password.')
            return render(request, 'login.html', {'selected_role': selected_role})

        if user.status.lower() != 'active':
            messages.error(request, 'Your account is not active. Contact the bank.')
            return render(request, 'login.html', {'selected_role': selected_role})

        if user.role != selected_role:
            messages.error(request, 'Invalid email or password.')
            return render(request, 'login.html', {'selected_role': selected_role})

        request.session.cycle_key()

        request.session['user_id'] = user.user_id
        request.session['user_name'] = user.full_name
        request.session['user_role'] = user.role

        if user.role == 'customer':
            return redirect('customer_dashboard')

        elif user.role == 'bank':
            return redirect('bank_dashboard')

        elif user.role == 'admin':
            return redirect('admin_dashboard')

        request.session.flush()
        messages.error(request, 'Invalid user role.')
        return redirect('login')

    return render(request, 'login.html')


# ROLE AUTHENTICATION
def role_required(required_role):

    def decorator(view_function):

        @wraps(view_function)
        def wrapper(request, *args, **kwargs):

            user_id = request.session.get('user_id')

            if not user_id:
                messages.error(request, 'Please login first.')
                return redirect('login')

            user = Login.objects.filter(user_id=user_id).first()

            if user is None:
                request.session.flush()
                messages.error(request, 'User account not found.')
                return redirect('login')

            if user.status.lower() != 'active':
                request.session.flush()
                messages.error(request, 'Your account is not active.')
                return redirect('login')

            if user.role != required_role:
                messages.error(request, 'You are not authorized to access this page.')
                return redirect('login')

            return view_function(request, *args, **kwargs)

        return wrapper

    return decorator


# CUSTOMER DASHBOARD
@role_required('customer')
def customer_dashboard(request):

    context = {
        'user_name': request.session.get('user_name')
    }

    return render(request, 'customer/dashboard.html', context)


# BANK DASHBOARD
@role_required('bank')
def bank_dashboard(request):

    context = {
        'user_name': request.session.get('user_name')
    }

    return render(request, 'bank/dashboard.html', context)


# ADMIN DASHBOARD
@role_required('admin')
def admin_dashboard(request):

    context = {
        'user_name': request.session.get('user_name')
    }

    return render(request, 'admin/dashboard.html', context)


# CUSTOMER PROFILE
@role_required('customer')
def customer_profile(request):

    customer_id = request.session.get('user_id')

    user = Login.objects.get(
        user_id=customer_id,
        role='customer'
    )

    return render(
        request,
        'customer/profile.html',
        {'user': user}
    )


# LOGOUT
def logout_view(request):

    request.session.flush()

    messages.success(request, 'You have logged out successfully.')

    return redirect('home')