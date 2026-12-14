FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
ARG VITE_API_BASE_URL=/api
ARG VITE_APP_NAME=Auth\ Admin
ARG VITE_SSE_URL=/events
ARG VITE_TENANT_MANAGER_PUBLIC_URL=http://localhost:5176/tenant-manager/
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
ENV VITE_APP_NAME=${VITE_APP_NAME}
ENV VITE_SSE_URL=${VITE_SSE_URL}
ENV VITE_TENANT_MANAGER_PUBLIC_URL=${VITE_TENANT_MANAGER_PUBLIC_URL}
RUN npm run build

FROM nginx:1.27-alpine
RUN apk upgrade --no-cache
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
