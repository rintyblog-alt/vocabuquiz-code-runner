FROM node:20-slim

# Python・Java・gcc・Go・Ruby をインストール
RUN apt-get update && apt-get install -y \
  python3 \
  python3-pip \
  default-jdk \
  gcc \
  g++ \
  golang-go \
  ruby \
  bash \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json .
RUN npm install
COPY . .

EXPOSE 3001
CMD ["node", "index.js"]
