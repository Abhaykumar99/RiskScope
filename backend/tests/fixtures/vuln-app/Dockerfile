FROM node:latest
WORKDIR /app
COPY . .
RUN npm install --force
USER root
CMD ["node", "src/index.js"]
