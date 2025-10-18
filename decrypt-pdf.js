import fs from "fs";
import forge from "node-forge";

// Cargar archivo JSON cifrado
const encryptedData = JSON.parse(fs.readFileSync("encrypted_pdf.json", "utf8"));

// Cargar llave privada PEM (sin contraseña)
const privatePem = fs.readFileSync("private.pem", "utf8");
const privateKey = forge.pki.privateKeyFromPem(privatePem);

// Decodificar base64
const encryptedKeyBytes = forge.util.decode64(encryptedData.encryptedKey);
const iv = forge.util.decode64(encryptedData.iv);
const encryptedPdfBytes = forge.util.decode64(encryptedData.encryptedPdf);

// 1️⃣ Desencriptar la clave AES con la llave privada RSA
const aesKey = privateKey.decrypt(encryptedKeyBytes, "RSA-OAEP", {
  md: forge.md.sha256.create(),
});

// 2️⃣ Crear decifrador AES-CBC con la clave e IV
const decipher = forge.cipher.createDecipher("AES-CBC", aesKey);
decipher.start({ iv });
decipher.update(forge.util.createBuffer(encryptedPdfBytes));
const success = decipher.finish();

if (!success) {
  console.error("❌ Error: no se pudo descifrar el PDF");
  process.exit(1);
}

// 3️⃣ Obtener los bytes del PDF descifrado
const decryptedBytes = decipher.output.getBytes();
const buffer = Buffer.from(decryptedBytes, "binary");

// 4️⃣ Guardar el archivo PDF descifrado
fs.writeFileSync("decrypted.pdf", buffer);
console.log("✅ PDF descifrado guardado como decrypted.pdf");
