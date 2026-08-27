from datetime import datetime,timedelta,timezone
from typing import Any
from fastapi import FastAPI,Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
import jwt
from pydantic import BaseModel
from passlib.context import CryptContext

#configuracao de seguranca
SECRET_KEY = "acf12625a545dcb37eaf0a7429ee29a95e773cacbc0f9e8dc9d6cdea1280b3f1"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

#contexto para hash de senhas
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

#rota em que o fastapi interceptara a requisicao
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

app = FastAPI()

## SIMULACAO DE BANCO DE DADOS ##
## ALICE - ADM
## BOB - USER

USERS_DB = {
    "alice": {
        "username": "alice",
        "hashed_password": pwd_context.hash("senha123"),
        "roles": "admin",
    },
    "bob": {
        "username": "alice",
        "hashed_password": pwd_context.hash("senha456"),
        "roles": "user",
    },
}

## MODELO PYDANTIC
class Token(BaseModel):
    access_token: str
    token_type: str

class UserSchema(BaseModel):
    username: str
    roles: str


# --- FUNÇÕES AUXILIARES ---
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

# --- 1. CAMADA DE AUTENTICAÇÃO ---
def create_access_token(data: dict[str,Any]) -> str :
    """Gera um token JWT com tempo de expiração."""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme)) -> UserSchema:
    """Valida o token JWT e retorna os dados do usuário autenticado."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="token inválido ou expirado.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str | None = payload.get("sub")
        roles: str | None = payload.get("roles")
        if username is None or roles is None:
            raise credentials_exception
        return UserSchema(username=username, roles=roles)
    except jwt.PyJWKError:
        raise credentials_exception

# --- 2. CAMADA DE AUTORIZAÇÃO (CONTROLE DE ACESSO) ---
class RoleCheckr:
    """Classe para validar se o usuário possui a permissão necessária."""
    def __init__(self, allowed_roles: list[str]):
        self.allowed_roles = allowed_roles

    def __call__(self, user:UserSchema, token: str = Depends(get_current_user)) -> UserSchema :
        if user.roles not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Você não tem permissão para acessar este recurso.",
            )
        return user

##--- ROTAS DA API ---##
@app.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """Rota de Autenticação: Gera o token se as credenciais forem válidas."""
    user = USERS_DB.get(form_data.username)

    if not user or not verify_password(form_data.password,  user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuário ou Senha incorretos.",
        )
    # O "sub" (subject) guarda a identidade do usuário no JWT
    token_data  = {"sub": user["username"], "role": user["role"]}
    access_token = create_access_token(data=token_data)

    return {"access_token": access_token, "token_type": "bearer"}


@app.get('/perfil')
def get_perfil(current_user: UserSchema = Depends(get_current_user)):
    """Rota Autenticada: Qualquer usuário logado pode acessar."""
    return {"mensagem": f"Olá {current_user.username}!", "dados_do_usuario": current_user}


@app.get('/admin-only')
def get_admin_data(current_user: UserSchema = Depends(RoleCheckr(["admin"]))):
    """Rota Autorizada: Apenas usuários com a role 'admin' podem acessar."""
    return {"mensagem": f"Acesso concedido ao administrador: {current_user.username}"}