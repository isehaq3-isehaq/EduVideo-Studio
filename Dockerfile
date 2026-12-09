FROM python:3.10-slim

# تثبيت أداة FFmpeg لمعالجة الفيديوهات برمجياً
RUN apt-get update && apt-get install -y \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# نسخ ملف متطلبات المكتبات
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# نسخ كود التطبيق (بما فيه حزمة الحماية haris)
COPY . .

# 🛡️ إعدادات حارس: Cloud Run يضع بروكسي واحداً أمام التطبيق
# HARIS_EVOLVE_HOURS: دورة تطور ذاتي كل 24 ساعة. لحفظ ما يتعلّمه النظام بين إعادات التشغيل
# عرّف HARIS_GCS_BUCKET في Cloud Run (يمكن استخدام نفس GCS_BUCKET_NAME).
ENV HARIS_TRUSTED_HOPS=1 \
    HARIS_DATA_DIR=/tmp/haris \
    HARIS_EVOLVE_HOURS=24

# 🔒 تشغيل التطبيق بمستخدم عادي بدل root لتقليل أثر أي اختراق
RUN useradd --create-home --uid 10001 appuser && chown -R appuser /app
USER appuser

# تشغيل خادم المخرج على المنفذ المحدد من Cloud Run
CMD exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8080} 
