const { onDocumentUpdated } = require("firebase-functions/v2/firestore");
const admin = require("firebase-admin");
const nodemailer = require("nodemailer");

admin.initializeApp();

// Setup the Gmail connection
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: 'YOUR_EMAIL@gmail.com', pass: 'YOUR_APP_PASSWORD' }
});

exports.executeTakedown = onDocumentUpdated("flagged_incidents/{incidentId}", async (event) => {
    const afterData = event.data.after.data();
    
    // Only fire if the status changes specifically to 'takedown_requested'
    if (afterData.status !== 'takedown_requested') return null;

    try {
        const mailOptions = {
            from: 'Integrit-E Automation <YOUR_EMAIL@gmail.com>',
            to: 'dmca@telegram.org', // Target legal department
            subject: `URGENT: DMCA Takedown Notice [ID: ${event.params.incidentId}]`,
            html: `<h3>Notice of Copyright Infringement</h3>
                   <p>Unauthorized overlay detected: <strong>${afterData.detected_brand}</strong></p>
                   <p>Source: ${afterData.source_channel}</p>`,
            attachments: [{ filename: `evidence.jpg`, path: afterData.frame_url }]
        };

        await transporter.sendMail(mailOptions);
        
        // Update database to show it was handled
        return event.data.after.ref.update({ status: 'takedown_sent' });
    } catch (error) {
        console.error("Failed:", error);
    }
});