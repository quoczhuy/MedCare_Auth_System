import os
import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, field_validator
from dotenv import load_dotenv

# Load cấu hình môi trường
load_dotenv()
SECRET_KEY = os.getenv("MEDCARE_SECRET_KEY", "fallback_secret_key_if_env_missing")

app = FastAPI(title="MedCare E-Prescription Auth System")
security = HTTPBearer()

# Mock Database lưu trên RAM (Tuyệt đối không lưu plaintext password)
# Cấu trúc: {"username": {"hashed_password": b"...", "role": "doctor/pharmacist"}}
fake_db = {}

# Schema kiểm tra dữ liệu đầu vào
class UserRegister(BaseModel):
    username: str
    password: str
    role: str

    @field_validator('role')
    def validate_role(cls, v):
        if v not in ['doctor', 'pharmacist']:
            raise ValueError('Role chỉ có thể là "doctor" hoặc "pharmacist"')
        return v

class UserLogin(BaseModel):
    username: str
    password: str

# Dependency trích xuất và xác thực JWT
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        # Giải mã và xác thực chữ ký, tự động kiểm tra thời hạn (exp)
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired"
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

# ---------------------------------------------------------
# PHẦN 1: ĐĂNG KÝ TÀI KHOẢN NHÂN VIÊN Y TẾ
# ---------------------------------------------------------
@app.post("/api/v1/medical/register", status_code=status.HTTP_201_CREATED)
def register(user: UserRegister):
    if user.username in fake_db:
        raise HTTPException(status_code=400, detail="Username đã tồn tại.")
    
    # Hash mật khẩu bằng bcrypt kèm salt ngẫu nhiên
    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(user.password.encode('utf-8'), salt)
    
    # Lưu tài khoản kèm vai trò (role)
    fake_db[user.username] = {
        "hashed_password": hashed_password,
        "role": user.role
    }
    return {"message": "Tài khoản nhân viên y tế đã được tạo thành công."}

# ---------------------------------------------------------
# PHẦN 2 & 3: ĐĂNG NHẬP & CẤP PHÁT JWT (ROLE-BASED)
# ---------------------------------------------------------
@app.post("/api/v1/medical/login")
def login(user: UserLogin):
    db_user = fake_db.get(user.username)
    
    # Báo lỗi chung chung nếu sai thông tin
    if not db_user or not bcrypt.checkpw(user.password.encode('utf-8'), db_user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thông tin đăng nhập không chính xác"
        )
    
    now = datetime.now(timezone.utc)
    # Khởi tạo Payload chứa định danh, role và thời gian hết hạn (20 phút)
    payload = {
        "sub": user.username,
        "role": db_user["role"],
        "iat": now,
        "exp": now + timedelta(minutes=20)
    }
    
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}

# ---------------------------------------------------------
# PHẦN 4: API NGHIỆP VỤ BẢO MẬT (PROTECTED ROUTES)
# ---------------------------------------------------------

# Endpoint 1: Ký đơn thuốc (Chỉ dành cho Bác sĩ)
@app.post("/api/v1/prescriptions")
def create_prescription(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "doctor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không đủ quyền hạn. Chỉ bác sĩ mới được phép ký đơn thuốc."
        )
    return {
        "message": "Đơn thuốc điện tử đã được ký và khởi tạo thành công.",
        "doctor_id": current_user.get("sub")
    }

# Endpoint 2: Xem đơn thuốc (Dành cho cả Bác sĩ và Dược sĩ)
@app.get("/api/v1/prescriptions/view")
def view_prescriptions(current_user: dict = Depends(get_current_user)):
    role = current_user.get("role")
    if role not in ["doctor", "pharmacist"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="Không đủ quyền hạn truy cập."
        )
    return {
        "message": "Truy xuất danh sách đơn thuốc điện tử thành công.",
        "viewer_role": role,
        "viewer_id": current_user.get("sub")
    }
