from pydantic import BaseModel, EmailStr, field_validator
from typing import Optional
import re


# Модель для задания 3.1
class UserCreate(BaseModel):
    name: str
    email: EmailStr
    age: Optional[int] = None
    is_subscribed: Optional[bool] = None

    @field_validator('age')
    @classmethod
    def validate_age(cls, v):
        if v is not None and v <= 0:
            raise ValueError('Возраст должен быть положительным числом')
        return v


# Модель для задания 3.2
class Product(BaseModel):
    product_id: int
    name: str
    category: str
    price: float


# Модели для заданий 5.1-5.3
class LoginData(BaseModel):
    username: str
    password: str


# Модель для задания 5.4
class CommonHeaders(BaseModel):
    user_agent: str
    accept_language: str

    @field_validator('accept_language')
    @classmethod
    def validate_accept_language(cls, v):
        pattern = r'^[a-zA-Z]{2,3}(-[a-zA-Z]{2,3})?(,[a-zA-Z]{2,3}(-[a-zA-Z]{2,3})?;q=\d\.\d)*$'
        if not re.match(pattern, v):
            raise ValueError('Неверный формат заголовка Accept-Language')
        return v