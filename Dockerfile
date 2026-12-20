# سكينة شات — صورة واحدة تشغّل السيرفر والواجهة
FROM node:22-slim

ENV NODE_ENV=production
WORKDIR /app

# مكتبة قاعدة البيانات الوحيدة (pg) — بتشتغل بس لو فيه DATABASE_URL
COPY package.json package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund

COPY server ./server
COPY public ./public

# المسار ده بيتستخدم لو شغّلت على SQLite محليًا أو على سيرفر عنده قرص ثابت
ENV CHAT_DATA_DIR=/data
RUN mkdir -p /data

ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "--experimental-sqlite", "server/index.js"]
