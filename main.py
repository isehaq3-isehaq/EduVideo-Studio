import os
import json
import logging
import secrets
import shutil
import tempfile
import uuid
from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends, Header
from pydantic import BaseModel, Field
from google.cloud import storage
import google.generativeai as genai
import requests
from moviepy.editor import ImageClip, AudioFileClip, CompositeVideoClip, CompositeAudioClip

from haris import HarisGuard

logger = logging.getLogger("eduvideo")

app = FastAPI(title="AI Educational Video Engine")

# 🛡️ حارس: جدار حماية يصدّ محاولات الاختراق، يحظر المهاجمين، وينشئ سدوداً افتراضية تلقائياً
app.add_middleware(HarisGuard)

# ---------------------------------------------------------
# 1. تهيئة المتغيرات ومفاتيح الـ APIs
# ---------------------------------------------------------
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
ELEVENLABS_API_KEY = os.getenv("ELEVENLABS_API_KEY")
GCS_BUCKET_NAME = os.getenv("GCS_BUCKET_NAME")
# مفتاح الوصول لنقطة الاتصال: يُرسل في الترويسة X-API-Key
APP_API_KEY = os.getenv("APP_API_KEY")

genai.configure(api_key=GEMINI_API_KEY)
storage_client = storage.Client()

# معرفات أصوات الشخصيات في ElevenLabs (يتم استبدالها بـ Voice IDs الخاصة بك)
VOICE_IDS = {
    "تعابير": "VOICE_ID_TAABEER",
    "رسّام": "VOICE_ID_RASSAM"
}

# 🔒 التحقق من هوية المستدعي (يُرفض أي طلب بدون مفتاح صحيح)
def require_api_key(x_api_key: str | None = Header(default=None)):
    if not APP_API_KEY:
        raise HTTPException(status_code=503, detail="الخدمة غير مهيأة: متغير APP_API_KEY غير معرّف على الخادم.")
    if not x_api_key or not secrets.compare_digest(x_api_key.encode(), APP_API_KEY.encode()):
        raise HTTPException(status_code=401, detail="مفتاح الوصول غير صحيح.")


class LessonRequest(BaseModel):
    topic: str = Field(min_length=2, max_length=200)
    duration_seconds: int = Field(default=40, ge=10, le=120)
    # اسم ملف فقط (بدون / أو ..) لمنع اجتياز المسارات
    background_image_name: str = Field(max_length=64, pattern=r"^[A-Za-z0-9_-]{1,50}\.(png|jpg|jpeg|webp)$")


MAX_LINES = 30
MAX_LINE_SECONDS = 20
MAX_TEXT_CHARS = 400


def validate_script(script, max_total: int):
    """التحقق من مخرجات Gemini قبل استخدامها (حماية من حقن التعليمات والمخرجات الشاذة)."""
    if not isinstance(script, list) or not 0 < len(script) <= MAX_LINES:
        raise ValueError("سيناريو غير صالح من النموذج")
    clean, total = [], 0
    for item in script:
        if not isinstance(item, dict):
            raise ValueError("سطر سيناريو غير صالح")
        character, text, duration = item.get("character"), item.get("text"), item.get("duration")
        if character not in VOICE_IDS or not isinstance(text, str) or not text.strip():
            raise ValueError("شخصية أو نص غير صالح في السيناريو")
        if not isinstance(duration, (int, float)) or not 0 < duration <= MAX_LINE_SECONDS:
            raise ValueError("مدة سطر غير صالحة في السيناريو")
        total += duration
        clean.append({"character": character, "text": text.strip()[:MAX_TEXT_CHARS], "duration": duration})
    if total > max_total * 1.5:
        raise ValueError("مدة السيناريو الإجمالية أطول من المسموح")
    return clean

# ---------------------------------------------------------
# 2. وظيفة توليد النص الحواري عبر Gemini API
# ---------------------------------------------------------
def generate_script(topic: str, duration: int):
    model = genai.GenerativeModel('gemini-1.5-flash')
    prompt = f"""
    قم بكتابة سيناريو تعليمي للأطفال باللغة العربية حول موضوع: "{topic}".
    المدة المطلوبة: {duration} ثانية.
    الشخصيات المتاحة: "تعابير" و "رسّام".
    
    قم بإرجاع النتيجة بصيغة JSON حصرية بالطريقة التالية دون أي نص إضافي:
    [
        {{"character": "تعابير", "text": "النص هنا", "duration": 5}},
        {{"character": "رسّام", "text": "النص هنا", "duration": 6}}
    ]
    """
    response = model.generate_content(prompt)
    clean_json = response.text.replace("```json", "").replace("```", "").strip()
    return validate_script(json.loads(clean_json), duration)

# ---------------------------------------------------------
# 3. وظيفة تحويل النص إلى صوت عبر ElevenLabs API
# ---------------------------------------------------------
def text_to_speech(character: str, text: str, output_path: str):
    voice_id = VOICE_IDS.get(character)
    if not voice_id:
        raise ValueError(f"شخصية غير معروفة: {character}")
        
    url = f"https://api.elevenlabs.io/v1/text-to-speech/{voice_id}"
    headers = {
        "Accept": "audio/mpeg",
        "Content-Type": "application/json",
        "xi-api-key": ELEVENLABS_API_KEY
    }
    data = {
        "text": text,
        "model_id": "eleven_multilingual_v2",
        "voice_settings": {"stability": 0.5, "similarity_boost": 0.75}
    }
    response = requests.post(url, json=data, headers=headers, timeout=60)
    if response.status_code == 200:
        with open(output_path, "wb") as f:
            f.write(response.content)
    else:
        logger.error("ElevenLabs error %s: %s", response.status_code, response.text[:500])
        raise Exception("خطأ في توليد الصوت")

# ---------------------------------------------------------
# 4. وظيفة تنزيل الملفات من Google Cloud Storage
# ---------------------------------------------------------
def download_from_gcs(blob_name: str, local_path: str):
    bucket = storage_client.bucket(GCS_BUCKET_NAME)
    blob = bucket.blob(blob_name)
    blob.download_to_filename(local_path)

# ---------------------------------------------------------
# 5. محرك دمج الطبقات وإخراج الفيديو النهائي (FFmpeg / MoviePy)
# ---------------------------------------------------------
def render_video(script_data, bg_image_name: str, output_video_path: str, work_dir: str):
    # 1. تنزيل صورة الخلفية (الاسم مُتحقق منه مسبقاً، و basename طبقة حماية إضافية)
    safe_bg = os.path.basename(bg_image_name)
    local_bg_path = os.path.join(work_dir, "background" + os.path.splitext(safe_bg)[1])
    download_from_gcs(f"backgrounds/{safe_bg}", local_bg_path)
    
    # 2. تنزيل أصول الشخصيات (صور مفرغة PNG)
    local_taabeer_path = os.path.join(work_dir, "taabeer.png")
    local_rassam_path = os.path.join(work_dir, "rassam.png")
    download_from_gcs("characters/taabeer.png", local_taabeer_path)
    download_from_gcs("characters/rassam.png", local_rassam_path)

    # 3. حساب الطول الإجمالي للفيديو
    total_duration = sum([item['duration'] for item in script_data])
    
    # تجهيز طبقة الخلفية
    bg_clip = ImageClip(local_bg_path).set_duration(total_duration).resize(newsize=(1080, 1920))
    
    # تجهيز كليبات الشخصيات بمواقع ثابتة (يمين ويسار الشاشة)
    taabeer_clip = ImageClip(local_taabeer_path).set_duration(total_duration).resize(width=450).set_position((50, 900))
    rassam_clip = ImageClip(local_rassam_path).set_duration(total_duration).resize(width=450).set_position((580, 900))

    # 4. توليد الأصوات ودمج التزامن الزمني
    audio_clips = []
    current_time = 0
    
    for idx, line in enumerate(script_data):
        audio_file = os.path.join(work_dir, f"speech_{idx}.mp3")
        text_to_speech(line['character'], line['text'], audio_file)
        
        audio = AudioFileClip(audio_file).set_start(current_time)
        audio_clips.append(audio)
        current_time += line['duration']

    # 5. دمج كل الطبقات
    final_video = CompositeVideoClip([bg_clip, taabeer_clip, rassam_clip])
    final_audio = CompositeAudioClip(audio_clips)  # التجميع الصوتي
    final_video = final_video.set_audio(final_audio)

    # 6. التصدير النهائي بصيغة MP4 موحدة لـ Shorts
    final_video.write_videofile(
        output_video_path,
        fps=30,
        codec="libx264",
        audio_codec="aac",
        preset="ultrafast"
    )

# ---------------------------------------------------------
# 6. نقطة الاتصال (API Endpoint) لإنشاء الفيديو
# ---------------------------------------------------------
@app.post("/generate-lesson-video", dependencies=[Depends(require_api_key)])
def create_lesson_video(request: LessonRequest, background_tasks: BackgroundTasks):
    # مجلد عمل مستقل لكل طلب، واسم ملف عشوائي لا يعتمد على مدخلات المستخدم
    job_id = uuid.uuid4().hex
    work_dir = tempfile.mkdtemp(prefix=f"lesson_{job_id}_")
    try:
        # توليد الحوار تلقائياً
        script = generate_script(request.topic, request.duration_seconds)
        
        output_path = os.path.join(work_dir, f"final_{job_id}.mp4")
        
        # تشغيل التجميع والمعالجة
        render_video(script, request.background_image_name, output_path, work_dir)
        
        # رفع الفيديو الناتج إلى Storage Bucket
        bucket = storage_client.bucket(GCS_BUCKET_NAME)
        blob = bucket.blob(f"exports/final_{job_id}.mp4")
        blob.metadata = {"topic": request.topic}
        blob.upload_from_filename(output_path)
        
        return {
            "status": "success",
            "message": "تم إنتاج الفيديو بنجاح",
            "job_id": job_id,
            "download_url": blob.public_url,
            "script_used": script
        }
    except Exception:
        # تسجيل التفاصيل داخلياً فقط، وإرجاع رقم مرجعي بدل كشف الخطأ الداخلي
        logger.exception("فشل إنتاج الفيديو job=%s", job_id)
        raise HTTPException(status_code=500, detail=f"تعذّر إنتاج الفيديو. الرقم المرجعي: {job_id}")
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
