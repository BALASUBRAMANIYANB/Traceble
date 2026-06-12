import os
import json
import hashlib
import secrets
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import jwt
from functools import wraps

class TenantStatus(Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    TRIAL = "trial"
    EXPIRED = "expired"

class UserRole(Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    INVESTIGATOR = "investigator"

class SubscriptionPlan(Enum):
    FREE = "free"
    BASIC = "basic"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"

@dataclass
class Tenant:
    tenant_id: str
    name: str
    domain: str
    status: TenantStatus
    subscription_plan: SubscriptionPlan
    created_at: datetime
    expires_at: datetime
    max_users: int
    max_storage_gb: int
    max_cases_per_month: int
    api_rate_limit: int
    features: List[str]
    settings: Dict
    contact_email: str
    contact_phone: str

@dataclass
class User:
    user_id: str
    tenant_id: str
    username: str
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime]
    permissions: List[str]
    settings: Dict

@dataclass
class TenantUsage:
    tenant_id: str
    current_users: int
    current_storage_gb: float
    current_cases_this_month: int
    api_calls_today: int
    last_updated: datetime

class TenantManager:
    """Multi-tenant management system for TraceBack."""
    
    def __init__(self, config_path: str = "config/tenant_config.json"):
        self.config_path = config_path
        self.config = self._load_config()
        self.tenants = {}
        self.users = {}
        self.usage_stats = {}
        self.sessions = {}
        
        # Ensure directories exist
        os.makedirs("config", exist_ok=True)
        os.makedirs("data/tenants", exist_ok=True)
        
        # Load existing data
        self._load_tenants()
        self._load_users()
        self._load_usage_stats()
        
        # Initialize JWT secret
        self.jwt_secret = self.config.get('jwt_secret', secrets.token_urlsafe(32))
    
    def _load_config(self) -> Dict:
        """Load tenant configuration."""
        default_config = {
            "jwt_secret": secrets.token_urlsafe(32),
            "jwt_expiry_hours": 24,
            "session_timeout_minutes": 60,
            "default_trial_days": 30,
            "rate_limit_window_minutes": 60,
            "enable_tenant_isolation": True,
            "default_features": ["basic_analysis", "standard_reports"],
            "storage_path": "data/tenants"
        }
        
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    config = json.load(f)
                    return {**default_config, **config}
        except Exception as e:
            print(f"Error loading tenant config: {e}")
        
        return default_config
    
    def create_tenant(self, name: str, domain: str, contact_email: str,
                     subscription_plan: SubscriptionPlan = SubscriptionPlan.TRIAL,
                     trial_days: int = None) -> str:
        """Create a new tenant."""
        # Generate tenant ID
        tenant_id = f"TEN_{datetime.now().strftime('%Y%m%d')}_{str(uuid.uuid4())[:8].upper()}"
        
        # Set trial period
        if subscription_plan == SubscriptionPlan.TRIAL:
            trial_days = trial_days or self.config.get('default_trial_days', 30)
            expires_at = datetime.now() + timedelta(days=trial_days)
        else:
            expires_at = datetime.now() + timedelta(days=365)  # 1 year default
        
        # Get plan limits
        plan_limits = self._get_plan_limits(subscription_plan)
        
        # Create tenant directory
        tenant_dir = os.path.join(self.config.get('storage_path', 'data/tenants'), tenant_id)
        os.makedirs(tenant_dir, exist_ok=True)
        os.makedirs(os.path.join(tenant_dir, 'cases'), exist_ok=True)
        os.makedirs(os.path.join(tenant_dir, 'evidence'), exist_ok=True)
        os.makedirs(os.path.join(tenant_dir, 'reports'), exist_ok=True)
        os.makedirs(os.path.join(tenant_dir, 'logs'), exist_ok=True)
        
        # Create tenant object
        tenant = Tenant(
            tenant_id=tenant_id,
            name=name,
            domain=domain,
            status=TenantStatus.ACTIVE if subscription_plan != SubscriptionPlan.TRIAL else TenantStatus.TRIAL,
            subscription_plan=subscription_plan,
            created_at=datetime.now(),
            expires_at=expires_at,
            max_users=plan_limits['max_users'],
            max_storage_gb=plan_limits['max_storage_gb'],
            max_cases_per_month=plan_limits['max_cases_per_month'],
            api_rate_limit=plan_limits['api_rate_limit'],
            features=plan_limits['features'],
            settings={
                'timezone': 'UTC',
                'email_notifications': True,
                'auto_cleanup': True,
                'retention_days': 365
            },
            contact_email=contact_email,
            contact_phone=""
        )
        
        self.tenants[tenant_id] = tenant
        self._save_tenants()
        
        # Initialize usage stats
        self.usage_stats[tenant_id] = TenantUsage(
            tenant_id=tenant_id,
            current_users=0,
            current_storage_gb=0.0,
            current_cases_this_month=0,
            api_calls_today=0,
            last_updated=datetime.now()
        )
        self._save_usage_stats()
        
        return tenant_id
    
    def _get_plan_limits(self, plan: SubscriptionPlan) -> Dict:
        """Get limits for subscription plan."""
        plan_limits = {
            SubscriptionPlan.FREE: {
                'max_users': 2,
                'max_storage_gb': 5,
                'max_cases_per_month': 5,
                'api_rate_limit': 100,
                'features': ['basic_analysis', 'standard_reports']
            },
            SubscriptionPlan.BASIC: {
                'max_users': 5,
                'max_storage_gb': 20,
                'max_cases_per_month': 20,
                'api_rate_limit': 500,
                'features': ['basic_analysis', 'standard_reports', 'threat_intel']
            },
            SubscriptionPlan.PROFESSIONAL: {
                'max_users': 20,
                'max_storage_gb': 100,
                'max_cases_per_month': 100,
                'api_rate_limit': 2000,
                'features': ['basic_analysis', 'standard_reports', 'threat_intel', 'memory_forensics', 'sigma_rules']
            },
            SubscriptionPlan.ENTERPRISE: {
                'max_users': -1,  # Unlimited
                'max_storage_gb': 1000,
                'max_cases_per_month': -1,  # Unlimited
                'api_rate_limit': 10000,
                'features': ['basic_analysis', 'standard_reports', 'threat_intel', 'memory_forensics', 'sigma_rules', 'volatility', 'disk_images', 'advanced_analytics']
            },
            SubscriptionPlan.TRIAL: {
                'max_users': 5,
                'max_storage_gb': 10,
                'max_cases_per_month': 10,
                'api_rate_limit': 200,
                'features': ['basic_analysis', 'standard_reports', 'threat_intel']
            }
        }
        
        return plan_limits.get(plan, plan_limits[SubscriptionPlan.FREE])
    
    def create_user(self, tenant_id: str, username: str, email: str,
                   role: UserRole = UserRole.VIEWER, password: str = None) -> str:
        """Create a new user for a tenant."""
        if tenant_id not in self.tenants:
            raise ValueError("Tenant not found")
        
        tenant = self.tenants[tenant_id]
        
        # Check user limit
        if tenant.max_users > 0:  # -1 means unlimited
            current_users = len([u for u in self.users.values() if u.tenant_id == tenant_id and u.is_active])
            if current_users >= tenant.max_users:
                raise ValueError("User limit exceeded for tenant")
        
        # Generate user ID
        user_id = f"USR_{datetime.now().strftime('%Y%m%d')}_{str(uuid.uuid4())[:8].upper()}"
        
        # Hash password
        password_hash = self._hash_password(password or secrets.token_urlsafe(12))
        
        # Create user object
        user = User(
            user_id=user_id,
            tenant_id=tenant_id,
            username=username,
            email=email,
            role=role,
            is_active=True,
            created_at=datetime.now(),
            last_login=None,
            permissions=self._get_role_permissions(role),
            settings={
                'theme': 'light',
                'language': 'en',
                'email_notifications': True
            }
        )
        
        self.users[user_id] = user
        self._save_users()
        
        return user_id
    
    def _get_role_permissions(self, role: UserRole) -> List[str]:
        """Get permissions for user role."""
        permissions = {
            UserRole.ADMIN: [
                'tenant_manage', 'user_manage', 'case_create', 'case_edit', 'case_delete',
                'evidence_upload', 'evidence_download', 'reports_generate', 'reports_download',
                'api_access', 'settings_manage', 'billing_manage'
            ],
            UserRole.INVESTIGATOR: [
                'case_create', 'case_edit', 'case_delete', 'evidence_upload', 'evidence_download',
                'reports_generate', 'reports_download', 'api_access'
            ],
            UserRole.ANALYST: [
                'case_create', 'case_edit', 'evidence_upload', 'evidence_download',
                'reports_generate', 'reports_download', 'api_access'
            ],
            UserRole.VIEWER: [
                'case_view', 'evidence_download', 'reports_download'
            ]
        }
        
        return permissions.get(role, [])
    
    def authenticate_user(self, tenant_id: str, username: str, password: str) -> Optional[str]:
        """Authenticate user and return JWT token."""
        # Find user
        user = None
        for u in self.users.values():
            if u.tenant_id == tenant_id and u.username == username and u.is_active:
                user = u
                break
        
        if not user:
            return None
        
        # Verify password
        if not self._verify_password(password, self._get_user_password_hash(user.user_id)):
            return None
        
        # Check tenant status
        tenant = self.tenants.get(tenant_id)
        if not tenant or tenant.status != TenantStatus.ACTIVE:
            return None
        
        # Check if tenant is expired
        if datetime.now() > tenant.expires_at:
            return None
        
        # Update last login
        user.last_login = datetime.now()
        self._save_users()
        
        # Generate JWT token
        token = self._generate_jwt_token(user)
        
        # Store session
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = {
            'user_id': user.user_id,
            'tenant_id': tenant_id,
            'created_at': datetime.now(),
            'expires_at': datetime.now() + timedelta(hours=self.config.get('jwt_expiry_hours', 24))
        }
        
        return token
    
    def _generate_jwt_token(self, user: User) -> str:
        """Generate JWT token for user."""
        payload = {
            'user_id': user.user_id,
            'tenant_id': user.tenant_id,
            'username': user.username,
            'role': user.role.value,
            'permissions': user.permissions,
            'exp': datetime.now() + timedelta(hours=self.config.get('jwt_expiry_hours', 24)),
            'iat': datetime.now()
        }
        
        return jwt.encode(payload, self.jwt_secret, algorithm='HS256')
    
    def verify_jwt_token(self, token: str) -> Optional[Dict]:
        """Verify JWT token and return user info."""
        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=['HS256'])
            
            # Check if user exists and is active
            user = self.users.get(payload.get('user_id'))
            if not user or not user.is_active:
                return None
            
            # Check tenant status
            tenant = self.tenants.get(payload.get('tenant_id'))
            if not tenant or tenant.status != TenantStatus.ACTIVE:
                return None
            
            return payload
            
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None
    
    def check_permission(self, user_info: Dict, permission: str) -> bool:
        """Check if user has specific permission."""
        return permission in user_info.get('permissions', [])
    
    def check_feature_access(self, tenant_id: str, feature: str) -> bool:
        """Check if tenant has access to specific feature."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        return feature in tenant.features
    
    def update_usage_stats(self, tenant_id: str, usage_type: str, value: int = 1):
        """Update tenant usage statistics."""
        if tenant_id not in self.usage_stats:
            return
        
        usage = self.usage_stats[tenant_id]
        
        if usage_type == 'api_call':
            usage.api_calls_today += value
        elif usage_type == 'case_created':
            usage.current_cases_this_month += value
        elif usage_type == 'storage_used':
            usage.current_storage_gb += value / (1024**3)  # Convert bytes to GB
        
        usage.last_updated = datetime.now()
        self._save_usage_stats()
    
    def check_rate_limit(self, tenant_id: str) -> bool:
        """Check if tenant has exceeded rate limit."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        usage = self.usage_stats.get(tenant_id)
        if not usage:
            return True
        
        return usage.api_calls_today < tenant.api_rate_limit
    
    def check_storage_limit(self, tenant_id: str) -> bool:
        """Check if tenant has exceeded storage limit."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        if tenant.max_storage_gb < 0:  # Unlimited
            return True
        
        usage = self.usage_stats.get(tenant_id)
        if not usage:
            return True
        
        return usage.current_storage_gb < tenant.max_storage_gb
    
    def check_case_limit(self, tenant_id: str) -> bool:
        """Check if tenant has exceeded case limit."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        if tenant.max_cases_per_month < 0:  # Unlimited
            return True
        
        usage = self.usage_stats.get(tenant_id)
        if not usage:
            return True
        
        # Reset monthly counter if needed
        if usage.last_updated.month != datetime.now().month:
            usage.current_cases_this_month = 0
            usage.last_updated = datetime.now()
        
        return usage.current_cases_this_month < tenant.max_cases_per_month
    
    def get_tenant_info(self, tenant_id: str) -> Optional[Dict]:
        """Get tenant information."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return None
        
        usage = self.usage_stats.get(tenant_id, TenantUsage(
            tenant_id=tenant_id,
            current_users=0,
            current_storage_gb=0.0,
            current_cases_this_month=0,
            api_calls_today=0,
            last_updated=datetime.now()
        ))
        
        return {
            'tenant_id': tenant.tenant_id,
            'name': tenant.name,
            'domain': tenant.domain,
            'status': tenant.status.value,
            'subscription_plan': tenant.subscription_plan.value,
            'created_at': tenant.created_at.isoformat(),
            'expires_at': tenant.expires_at.isoformat(),
            'features': tenant.features,
            'settings': tenant.settings,
            'contact_email': tenant.contact_email,
            'usage': {
                'current_users': usage.current_users,
                'max_users': tenant.max_users,
                'current_storage_gb': usage.current_storage_gb,
                'max_storage_gb': tenant.max_storage_gb,
                'current_cases_this_month': usage.current_cases_this_month,
                'max_cases_per_month': tenant.max_cases_per_month,
                'api_calls_today': usage.api_calls_today,
                'api_rate_limit': tenant.api_rate_limit
            }
        }
    
    def list_tenants(self, status: Optional[TenantStatus] = None) -> List[Dict]:
        """List all tenants with optional status filter."""
        tenants_list = []
        
        for tenant in self.tenants.values():
            if status and tenant.status != status:
                continue
            
            usage = self.usage_stats.get(tenant.tenant_id, TenantUsage(
                tenant_id=tenant.tenant_id,
                current_users=0,
                current_storage_gb=0.0,
                current_cases_this_month=0,
                api_calls_today=0,
                last_updated=datetime.now()
            ))
            
            tenants_list.append({
                'tenant_id': tenant.tenant_id,
                'name': tenant.name,
                'domain': tenant.domain,
                'status': tenant.status.value,
                'subscription_plan': tenant.subscription_plan.value,
                'created_at': tenant.created_at.isoformat(),
                'expires_at': tenant.expires_at.isoformat(),
                'current_users': len([u for u in self.users.values() if u.tenant_id == tenant.tenant_id and u.is_active]),
                'usage': {
                    'storage_gb': usage.current_storage_gb,
                    'cases_this_month': usage.current_cases_this_month,
                    'api_calls_today': usage.api_calls_today
                }
            })
        
        return sorted(tenants_list, key=lambda x: x['created_at'], reverse=True)
    
    def upgrade_tenant(self, tenant_id: str, new_plan: SubscriptionPlan) -> bool:
        """Upgrade tenant to new subscription plan."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        # Update plan
        tenant.subscription_plan = new_plan
        plan_limits = self._get_plan_limits(new_plan)
        
        tenant.max_users = plan_limits['max_users']
        tenant.max_storage_gb = plan_limits['max_storage_gb']
        tenant.max_cases_per_month = plan_limits['max_cases_per_month']
        tenant.api_rate_limit = plan_limits['api_rate_limit']
        tenant.features = plan_limits['features']
        
        # Extend expiration
        tenant.expires_at = datetime.now() + timedelta(days=365)
        
        self._save_tenants()
        return True
    
    def suspend_tenant(self, tenant_id: str) -> bool:
        """Suspend tenant."""
        tenant = self.tenants.get(tenant_id)
        if not tenant:
            return False
        
        tenant.status = TenantStatus.SUSPENDED
        self._save_tenants()
        return True
    
    def _hash_password(self, password: str) -> str:
        """Hash password."""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def _verify_password(self, password: str, hash_value: str) -> bool:
        """Verify password against hash."""
        return hashlib.sha256(password.encode()).hexdigest() == hash_value
    
    def _get_user_password_hash(self, user_id: str) -> str:
        """Get user password hash (in real implementation, this would be stored securely)."""
        # This is a simplified version - in production, use proper password hashing
        return hashlib.sha256("default_password".encode()).hexdigest()
    
    def _load_tenants(self):
        """Load tenants from storage."""
        try:
            tenants_file = "config/tenants.json"
            if os.path.exists(tenants_file):
                with open(tenants_file, 'r') as f:
                    data = json.load(f)
                    
                    for tenant_id, tenant_dict in data.items():
                        self.tenants[tenant_id] = Tenant(
                            tenant_id=tenant_dict['tenant_id'],
                            name=tenant_dict['name'],
                            domain=tenant_dict['domain'],
                            status=TenantStatus(tenant_dict['status']),
                            subscription_plan=SubscriptionPlan(tenant_dict['subscription_plan']),
                            created_at=datetime.fromisoformat(tenant_dict['created_at']),
                            expires_at=datetime.fromisoformat(tenant_dict['expires_at']),
                            max_users=tenant_dict['max_users'],
                            max_storage_gb=tenant_dict['max_storage_gb'],
                            max_cases_per_month=tenant_dict['max_cases_per_month'],
                            api_rate_limit=tenant_dict['api_rate_limit'],
                            features=tenant_dict['features'],
                            settings=tenant_dict['settings'],
                            contact_email=tenant_dict['contact_email'],
                            contact_phone=tenant_dict.get('contact_phone', '')
                        )
        except Exception as e:
            print(f"Error loading tenants: {e}")
    
    def _load_users(self):
        """Load users from storage."""
        try:
            users_file = "config/users.json"
            if os.path.exists(users_file):
                with open(users_file, 'r') as f:
                    data = json.load(f)
                    
                    for user_id, user_dict in data.items():
                        self.users[user_id] = User(
                            user_id=user_dict['user_id'],
                            tenant_id=user_dict['tenant_id'],
                            username=user_dict['username'],
                            email=user_dict['email'],
                            role=UserRole(user_dict['role']),
                            is_active=user_dict['is_active'],
                            created_at=datetime.fromisoformat(user_dict['created_at']),
                            last_login=datetime.fromisoformat(user_dict['last_login']) if user_dict.get('last_login') else None,
                            permissions=user_dict['permissions'],
                            settings=user_dict['settings']
                        )
        except Exception as e:
            print(f"Error loading users: {e}")
    
    def _load_usage_stats(self):
        """Load usage statistics from storage."""
        try:
            usage_file = "config/usage_stats.json"
            if os.path.exists(usage_file):
                with open(usage_file, 'r') as f:
                    data = json.load(f)
                    
                    for tenant_id, usage_dict in data.items():
                        self.usage_stats[tenant_id] = TenantUsage(
                            tenant_id=usage_dict['tenant_id'],
                            current_users=usage_dict['current_users'],
                            current_storage_gb=usage_dict['current_storage_gb'],
                            current_cases_this_month=usage_dict['current_cases_this_month'],
                            api_calls_today=usage_dict['api_calls_today'],
                            last_updated=datetime.fromisoformat(usage_dict['last_updated'])
                        )
        except Exception as e:
            print(f"Error loading usage stats: {e}")
    
    def _save_tenants(self):
        """Save tenants to storage."""
        try:
            tenants_file = "config/tenants.json"
            os.makedirs(os.path.dirname(tenants_file), exist_ok=True)
            
            tenants_data = {}
            for tenant_id, tenant in self.tenants.items():
                tenants_data[tenant_id] = {
                    'tenant_id': tenant.tenant_id,
                    'name': tenant.name,
                    'domain': tenant.domain,
                    'status': tenant.status.value,
                    'subscription_plan': tenant.subscription_plan.value,
                    'created_at': tenant.created_at.isoformat(),
                    'expires_at': tenant.expires_at.isoformat(),
                    'max_users': tenant.max_users,
                    'max_storage_gb': tenant.max_storage_gb,
                    'max_cases_per_month': tenant.max_cases_per_month,
                    'api_rate_limit': tenant.api_rate_limit,
                    'features': tenant.features,
                    'settings': tenant.settings,
                    'contact_email': tenant.contact_email,
                    'contact_phone': tenant.contact_phone
                }
            
            with open(tenants_file, 'w') as f:
                json.dump(tenants_data, f, indent=2)
        except Exception as e:
            print(f"Error saving tenants: {e}")
    
    def _save_users(self):
        """Save users to storage."""
        try:
            users_file = "config/users.json"
            os.makedirs(os.path.dirname(users_file), exist_ok=True)
            
            users_data = {}
            for user_id, user in self.users.items():
                users_data[user_id] = {
                    'user_id': user.user_id,
                    'tenant_id': user.tenant_id,
                    'username': user.username,
                    'email': user.email,
                    'role': user.role.value,
                    'is_active': user.is_active,
                    'created_at': user.created_at.isoformat(),
                    'last_login': user.last_login.isoformat() if user.last_login else None,
                    'permissions': user.permissions,
                    'settings': user.settings
                }
            
            with open(users_file, 'w') as f:
                json.dump(users_data, f, indent=2)
        except Exception as e:
            print(f"Error saving users: {e}")
    
    def _save_usage_stats(self):
        """Save usage statistics to storage."""
        try:
            usage_file = "config/usage_stats.json"
            os.makedirs(os.path.dirname(usage_file), exist_ok=True)
            
            usage_data = {}
            for tenant_id, usage in self.usage_stats.items():
                usage_data[tenant_id] = {
                    'tenant_id': usage.tenant_id,
                    'current_users': usage.current_users,
                    'current_storage_gb': usage.current_storage_gb,
                    'current_cases_this_month': usage.current_cases_this_month,
                    'api_calls_today': usage.api_calls_today,
                    'last_updated': usage.last_updated.isoformat()
                }
            
            with open(usage_file, 'w') as f:
                json.dump(usage_data, f, indent=2)
        except Exception as e:
            print(f"Error saving usage stats: {e}")

# Decorator for tenant authentication
def tenant_required(f):
    """Decorator to require tenant authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # This would be implemented in the API layer
        # For now, it's a placeholder
        return f(*args, **kwargs)
    return decorated_function

# Global tenant manager instance
_global_tenant_manager = None

def get_tenant_manager() -> TenantManager:
    """Get the global tenant manager instance."""
    global _global_tenant_manager
    if _global_tenant_manager is None:
        _global_tenant_manager = TenantManager()
    return _global_tenant_manager
