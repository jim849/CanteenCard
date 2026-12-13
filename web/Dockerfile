FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

RUN groupadd --system --gid 10001 canteencard \
    && useradd --system --uid 10001 --gid canteencard --no-create-home canteencard \
    && install -d -m 0755 /app/exports \
    && printf 'receipt,kind,amount\n1,transfer,4.50\n2,topup,20.00\n' > /app/exports/transactions-2026-11.csv \
    && install -d -o canteencard -g canteencard -m 0750 /var/log/canteencard \
    && install -o canteencard -g canteencard -m 0640 /dev/null /var/log/canteencard/app.log

USER canteencard
EXPOSE 5000

CMD ["python", "app.py"]
