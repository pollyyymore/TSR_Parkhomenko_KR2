from fastapi import FastAPI, Request, Response, Cookie, HTTPException, Header, Depends
from fastapi.responses import JSONResponse
from models import UserCreate, Product, LoginData, CommonHeaders
from typing import Optional, List
import uuid
from itsdangerous import URLSafeSerializer, BadSignature
import time
from datetime import datetime

app = FastAPI(title="Контрольная работа №2")

# Секретный ключ для подписи кук
SECRET_KEY = "your-secret-key-here-change-in-production"
serializer = URLSafeSerializer(SECRET_KEY)

# Хранилище сессий (в реальном приложении используйте Redis/БД)
sessions = {}

# Демо-пользователи для аутентификации
DEMO_USERS = {
    "user123": {
        "password": "password123",
        "user_id": str(uuid.uuid4()),
        "name": "Иван Иванов",
        "email": "ivan@example.com"
    }
}

# Демо-данные продуктов для задания 3.2
sample_products = [
    {
        "product_id": 123,
        "name": "Smartphone",
        "category": "Electronics",
        "price": 599.99
    },
    {
        "product_id": 456,
        "name": "Phone Case",
        "category": "Accessories",
        "price": 19.99
    },
    {
        "product_id": 789,
        "name": "Iphone",
        "category": "Electronics",
        "price": 1299.99
    },
    {
        "product_id": 101,
        "name": "Headphones",
        "category": "Accessories",
        "price": 99.99
    },
    {
        "product_id": 202,
        "name": "Smartwatch",
        "category": "Electronics",
        "price": 299.99
    }
]


# ============ Задание 3.1 ============
@app.post("/create_user")
async def create_user(user: UserCreate):
    """
    Создание пользователя с валидацией данных
    """
    return {
        "name": user.name,
        "email": user.email,
        "age": user.age,
        "is_subscribed": user.is_subscribed
    }


# ============ Задание 3.2 ============
@app.get("/product/{product_id}")
async def get_product(product_id: int):
    """
    Получение информации о продукте по ID
    """
    for product in sample_products:
        if product["product_id"] == product_id:
            return product
    
    raise HTTPException(status_code=404, detail="Продукт не найден")


@app.get("/products/search")
async def search_products(
    keyword: str,
    category: Optional[str] = None,
    limit: Optional[int] = 10
):
    """
    Поиск продуктов по ключевому слову и категории
    """
    results = []
    keyword_lower = keyword.lower()
    
    for product in sample_products:
        if keyword_lower in product["name"].lower():
            if category is None or product["category"] == category:
                results.append(product)
        
        if len(results) >= limit:
            break
    
    return results[:limit]


# ============ Задания 5.1-5.3 ============
def verify_session(session_token: Optional[str] = Cookie(None)):
    """
    Проверка сессии пользователя
    """
    if not session_token:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )
    
    try:
        #Расшифрлвываем токен
        data = serializer.loads(session_token)
        user_id = data.get("user_id")
        timestamp = data.get("timestamp")
        
        if not user_id or not timestamp:
            raise HTTPException(
                status_code=401,
                detail="Invalid session"
            )
        
        # Проверяем существование сессии
        if user_id not in sessions:
            raise HTTPException(
                status_code=401,
                detail="Session expired"
            )
        
        session_data = sessions[user_id]
        current_time = time.time()
        last_activity = session_data["last_activity"]
        time_diff = current_time - last_activity
        
        # Проверяем, не истекла ли сессия (5 минут)
        if time_diff > 300:  # 300 секунд = 5 минут
            del sessions[user_id]
            raise HTTPException(
                status_code=401,
                detail="Session expired"
            )
        
        # Проверяем соответствие времени в куке и на сервере
        if abs(timestamp - last_activity) > 1:  # Допуск в 1 секунду
            raise HTTPException(
                status_code=401,
                detail="Invalid session"
            )
        
        # Обновляем время активности при необходимости
        should_update_cookie = time_diff >= 180 and time_diff < 300
        
        if should_update_cookie:
            sessions[user_id]["last_activity"] = current_time
        
        return {
            "user_id": user_id,
            "user_data": session_data["user_data"],
            "should_update_cookie": should_update_cookie,
            "current_time": current_time
        }
        
    except BadSignature:
        raise HTTPException(
            status_code=401,
            detail="Invalid session"
        )


@app.post("/login")
async def login(response: Response, login_data: LoginData):
    """
    Вход в систему с установкой сессионной куки
    """
    # Проверяем учетные данные
    if login_data.username not in DEMO_USERS:
        raise HTTPException(
            status_code=401,
            detail="Неверное имя пользователя или пароль"
        )
    
    user = DEMO_USERS[login_data.username]
    if user["password"] != login_data.password:
        raise HTTPException(
            status_code=401,
            detail="Неверное имя пользователя или пароль"
        )
    
    # Создаем сессию
    current_time = time.time()
    user_id = user["user_id"]
    
    # Сохраняем данные сессии
    sessions[user_id] = {
        "last_activity": current_time,
        "user_data": {
            "username": login_data.username,
            "name": user["name"],
            "email": user["email"]
        }
    }

    session_data = {
        "user_id": user_id,
        "timestamp": current_time
    }
    
    session_token = serializer.dumps(session_data)
    
    # Устанавливаем куку
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        max_age=300,  # 5 минут
        secure=False,  # Для тестирования
        samesite="lax"
    )
    
    return {
        "message": "Вход выполнен успешно",
        "user_id": user_id
    }


@app.get("/user")
async def get_user(session_info: dict = Depends(verify_session)):
    """
    Защищенный маршрут для получения информации о пользователе
    """
    return session_info["user_data"]


@app.get("/profile")
async def get_profile(
    response: Response,
    session_info: dict = Depends(verify_session)
):
    """
    Защищенный маршрут профиля с обновлением куки при необходимости
    """
    # Если нужно обновить куку
    if session_info["should_update_cookie"]:
        new_session_data = {
            "user_id": session_info["user_id"],
            "timestamp": session_info["current_time"]
        }
        new_token = serializer.dumps(new_session_data)
        
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            max_age=300,
            secure=False,
            samesite="lax"
        )
        
        return {
            **session_info["user_data"],
            "message": "Сессия продлена"
        }
    
    return {
        **session_info["user_data"],
        "message": "Сессия активна"
    }


# ============ Задание 5.4 ============
@app.get("/headers")
async def get_headers(
    user_agent: str = Header(..., alias="User-Agent"),
    accept_language: str = Header(..., alias="Accept-Language")
):
    """
    Получение заголовков запроса
    """
    return {
        "User-Agent": user_agent,
        "Accept-Language": accept_language
    }


@app.get("/info")
async def get_info(
    response: Response,
    user_agent: str = Header(..., alias="User-Agent"),
    accept_language: str = Header(..., alias="Accept-Language")
):
    """
    Получение информации с заголовками и серверным временем
    """
    # Добавляем заголовок с серверным временем
    server_time = datetime.now().isoformat()
    response.headers["X-Server-Time"] = server_time
    
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": user_agent,
            "Accept-Language": accept_language
        }
    }


# Обработчик ошибок валидации
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"detail": exc.errors(), "message": "Ошибка валидации данных"}
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)