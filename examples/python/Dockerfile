FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY iframe_demo_common ./iframe_demo_common
COPY iframe_client_7010_login_only.py iframe_client_7011_register_email.py iframe_client_7012_register_mfa.py ./
COPY iframe_client_7013_dev_portal.py ./
COPY iframe_client_9898_public.py iframe_client_9999_confidential.py ./

ENV DEMO_BIND=0.0.0.0
ENV PYTHONUNBUFFERED=1

# DEMO_MODULE:
#   iframe_client_7010_login_only | iframe_client_7011_register_email | iframe_client_7012_register_mfa
#   iframe_client_7013_dev_portal | iframe_client_9898_public | iframe_client_9999_confidential
CMD ["sh", "-c", "python ${DEMO_MODULE}.py"]
