# Klaso Backend

> REST API server for **Klaso**, built with **Express 5**, **Firebase Admin**, and **AWS S3** (presigned URLs & media uploads).

## Tech Stack

- **Runtime:** Node.js (ES Modules)
- **Framework:** Express `^5.2.1`
- **Auth & Database:** `firebase-admin`
- **Storage:** `@aws-sdk/client-s3`, `@aws-sdk/lib-storage`, `@aws-sdk/s3-request-presigner`
- **Uploads & Middleware:** `multer`, `cors`, `dotenv`

## Getting Started

1. **Install dependencies**

   ```bash
   npm install
   ```

2. **Configure environment variables**

   Create a `.env` file in the project root with your Firebase Admin credentials, AWS S3 bucket/keys, and `PORT`.

3. **Run the server**

   ```bash
   # Development (watch mode)
   npm run dev

   # Production
   npm start
   ```
