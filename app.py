import os
import json
import uuid
import base64
import re
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import (
    JWTManager, create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
import bcrypt
import requests as http_req
from bs4 import BeautifulSoup

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", uuid.uuid4().hex)
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY", uuid.uuid4().hex)
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=24)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///blog_to_linkedin.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")

CORS(app, resources={r"/api/*": {"origins": "*"}})
db = SQLAlchemy(app)
jwt = JWTManager(app)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def set_password(self, pw):
        self.password_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()

    def check_password(self, pw):
        return bcrypt.checkpw(pw.encode(), self.password_hash.encode())

    def to_dict(self):
        return {"id": self.id, "name": self.name, "email": self.email}


class GeneratedPost(db.Model):
    __tablename__ = "generated_posts"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=True)
    blog_url = db.Column(db.String(500), nullable=False)
    blog_title = db.Column(db.String(300), nullable=True)
    carousel_data = db.Column(db.Text, nullable=True)
    single_post_data = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {"id": self.id, "blog_url": self.blog_url, "blog_title": self.blog_title,
                "carousel": json.loads(self.carousel_data) if self.carousel_data else None,
                "singleImage": json.loads(self.single_post_data) if self.single_post_data else None,
                "created_at": self.created_at.isoformat()}


class TokenBlocklist(db.Model):
    __tablename__ = "token_blocklist"
    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(36), nullable=False)


@jwt.token_in_blocklist_loader
def check_token(h, p):
    return TokenBlocklist.query.filter_by(jti=p["jti"]).first() is not None


def err(msg, code=400):
    return jsonify({"error": msg}), code

def ok(data=None, msg="Success", code=200):
    r = {"message": msg}
    if data:
        r["data"] = data
    return jsonify(r), code


# ── Auth ──

@app.route("/api/auth/register", methods=["POST"])
def register():
    d = request.get_json() or {}
    name, email, pw = d.get("name","").strip(), d.get("email","").strip().lower(), d.get("password","")
    if len(name)<2: return err("Name too short")
    if "@" not in email: return err("Invalid email")
    if len(pw)<6: return err("Password too short")
    if User.query.filter_by(email=email).first(): return err("Email exists", 409)
    u = User(name=name, email=email)
    u.set_password(pw)
    db.session.add(u)
    db.session.commit()
    return ok({"user": u.to_dict(), "access_token": create_access_token(identity=u.id)}, "Registered", 201)

@app.route("/api/auth/login", methods=["POST"])
def login():
    d = request.get_json() or {}
    u = User.query.filter_by(email=d.get("email","").strip().lower()).first()
    if not u or not u.check_password(d.get("password","")): return err("Invalid credentials", 401)
    return ok({"user": u.to_dict(), "access_token": create_access_token(identity=u.id)})

@app.route("/api/auth/me", methods=["GET"])
@jwt_required()
def me():
    u = User.query.get(get_jwt_identity())
    return ok(u.to_dict()) if u else err("Not found", 404)


# ── Scraper ──

def scrape_blog(url):
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    try:
        r = http_req.get(url, headers=headers, timeout=20, allow_redirects=True)
        r.raise_for_status()
    except Exception as e:
        raise Exception(f"Could not fetch URL: {str(e)}")

    soup = BeautifulSoup(r.text, "lxml")

    title = ""
    if soup.title:
        title = soup.title.get_text(strip=True)
    og = soup.find("meta", property="og:title")
    if og and og.get("content"):
        title = og["content"]

    for tag in soup.find_all(["script", "style", "nav", "footer", "header", "aside", "iframe", "noscript", "form", "button", "svg"]):
        tag.decompose()

    body = soup.find("body") or soup
    parts = []
    for el in body.find_all(["h1","h2","h3","h4","h5","h6","p","li","blockquote","td"]):
        t = el.get_text(" ", strip=True)
        if len(t) > 15:
            parts.append(t)

    text = "\n\n".join(parts)

    if len(text.split()) < 30:
        text = body.get_text("\n", strip=True)
        text = re.sub(r"\n{3,}", "\n\n", text)

    words = text.split()
    if len(words) > 6000:
        text = " ".join(words[:6000])

    if len(words) < 30:
        raise Exception("Not enough text found on this page.")

    return {"title": title, "text": text, "word_count": len(words)}


# ── AI ──

def generate_with_ai(blog, brand=""):
    if not GROQ_API_KEY:
        raise Exception("GROQ_API_KEY not set")

    prompt = f"""You are an expert LinkedIn content strategist.

Create TWO LinkedIn posts from this blog - one CAROUSEL and one SINGLE IMAGE POST.

BLOG: {blog['title']}

CONTENT:
{blog['text'][:8000]}

{f'Brand: {brand}' if brand else ''}

Return ONLY valid JSON:
{{
  "blog_title": "title",
  "carousel": {{
    "slides": [
      {{"title": "Hook title", "body": "Subtitle"}},
      {{"title": "Point 1", "body": "Details in 2-3 sentences"}},
      {{"title": "Point 2", "body": "Details in 2-3 sentences"}},
      {{"title": "Point 3", "body": "Details in 2-3 sentences"}},
      {{"title": "Point 4", "body": "Details in 2-3 sentences"}},
      {{"title": "CTA", "body": "Call to action"}}
    ],
    "caption": "LinkedIn caption 150-250 words with hashtags"
  }},
  "singleImage": {{
    "tag": "CATEGORY TAG",
    "headline": "Bold headline max 10 words",
    "subtext": "Supporting line 1-2 sentences",
    "stat": "Key stat or null",
    "statLabel": "Stat label or null",
    "caption": "Different LinkedIn caption 150-250 words"
  }}
}}

Rules: Carousel 5-7 slides, punchy titles. Single image = most shareable moment. Different angles. JSON ONLY."""

    r = http_req.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"},
        json={"model": "llama-3.3-70b-versatile", "messages": [{"role": "user", "content": prompt}],
              "max_tokens": 4000, "temperature": 0.7},
        timeout=60
    )
    r.raise_for_status()
    content = r.json()["choices"][0]["message"]["content"]
    content = re.sub(r"^```json\s*", "", content.strip())
    content = re.sub(r"\s*```$", "", content.strip())
    result = json.loads(content)
    if "carousel" not in result or "singleImage" not in result:
        raise Exception("Invalid AI response")
    return result


# ── Generate ──

@app.route("/api/generate", methods=["POST"])
def generate():
    d = request.get_json() or {}
    url = d.get("url", "").strip()
    if not url:
        return err("URL required")
    if not url.startswith("http"):
        url = "https://" + url

    try:
        blog = scrape_blog(url)
    except Exception as e:
        return err(str(e), 422)

    try:
        result = generate_with_ai(blog, d.get("brand_name", ""))
    except Exception as e:
        return err(str(e), 500)

    return ok({
        "blog_title": result.get("blog_title", blog["title"]),
        "carousel": result.get("carousel"),
        "singleImage": result.get("singleImage"),
        "scrape_info": {"title": blog["title"], "word_count": blog["word_count"]},
    })


# ── History ──

@app.route("/api/posts", methods=["GET"])
@jwt_required()
def get_posts():
    posts = GeneratedPost.query.filter_by(user_id=get_jwt_identity()).order_by(GeneratedPost.created_at.desc()).limit(50).all()
    return ok({"posts": [p.to_dict() for p in posts]})


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "service": "Blog to LinkedIn Post Studio"})


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n=== Blog to LinkedIn Post Studio ===")
    print(f"Running at http://localhost:{port}")
    print(f"=====================================\n")
    app.run(host="0.0.0.0", port=port, debug=True)
