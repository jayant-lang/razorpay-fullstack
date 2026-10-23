/**
 * AegisRisk AI - Secure File Upload Pipeline
 * Validates MIME types, extensions, size limits, and prevents path traversal & executable attacks.
 */

const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const uploadDir = path.resolve(process.cwd(), 'server/uploads/evidence');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

// Whitelist allowed MIME types for dispute evidence (PDF, PNG, JPEG, WEBP)
const ALLOWED_MIME_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp'
]);

const ALLOWED_EXTENSIONS = new Set(['.pdf', '.png', '.jpg', '.jpeg', '.webp']);

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    // Generate cryptographically random sanitized filename with UUID
    const randomHex = crypto.randomBytes(16).toString('hex');
    const ext = path.extname(file.originalname).toLowerCase();
    const safeExt = ALLOWED_EXTENSIONS.has(ext) ? ext : '.bin';
    cb(null, `evidence_${Date.now()}_${randomHex}${safeExt}`);
  }
});

const fileFilter = (req, file, cb) => {
  const ext = path.extname(file.originalname).toLowerCase();
  
  if (!ALLOWED_EXTENSIONS.has(ext) || !ALLOWED_MIME_TYPES.has(file.mimetype)) {
    return cb(new Error('INVALID_FILE_TYPE: Only PDF, PNG, JPG, and WEBP evidence files are permitted.'));
  }

  // Prevent double extension attacks e.g. "invoice.pdf.exe"
  if (file.originalname.split('.').length > 2) {
    return cb(new Error('INVALID_FILENAME: Double extension detected.'));
  }

  cb(null, true);
};

const uploadEvidence = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5MB maximum file size limit
    files: 3 // Max 3 files per upload
  }
});

module.exports = {
  uploadEvidence
};
