package com.example.complaint_service.controller;

import com.example.complaint_service.ComplaintService;
import com.example.complaint_service.model.Complaint;
import com.example.complaint_service.repository.ComplaintRepo;
import com.example.complaint_service.security.EncryptionUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.LocalDateTime;
import java.util.List;

/**
 * MVC controller for complaint pages.
 *
 * Routes under /complaints/** require authentication (see ComplaintSecurityConfig).
 * Data stored in Mongo remains encrypted for a few sensitive fields:
 * - title, description, fileName, fileData
 */
@Controller
@RequestMapping("/complaints")
public class ComplaintController {

    @Autowired private ComplaintRepo complaintRepository;
    @Autowired private ComplaintService service;
    @Autowired private EncryptionUtil encryptionUtil;


    @GetMapping("/home")
    public String complaintsHome(Authentication auth, Model model) {
        if (auth == null) return "redirect:/login";
        model.addAttribute("username", auth.getName());
        return "complaint_home";
    }


    @GetMapping("/form")
    public String showComplaintForm(Model model, Authentication auth) {
        model.addAttribute("username", auth.getName());
        model.addAttribute("complaint", new Complaint());
        return "complaint_form";
    }

    /**
     * Handle complaint submission.
     *
     * Notes:
     * - reads parameters directly via @RequestParam to avoid binding surprises
     * - title/description optional; file optional
     * - sensitive data gets encrypted before persistence
     */
    @PostMapping(value = "/submit", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public String submitComplaint(@RequestParam(value = "title", required = false) String title,
                                  @RequestParam(value = "description", required = false) String description,
                                  @RequestParam(value = "file", required = false) MultipartFile file,
                                  Authentication auth) throws Exception {

        if (auth == null) return "redirect:/login";
        String username = auth.getName();

        /*
         * Debug logs helped during form wiring.
         * Swap to a logger (and/or remove) once flow stays stable.
         */
        System.out.println("UPLOAD dbg titleNull=" + (title == null));
        System.out.println("UPLOAD dbg descNull=" + (description == null));
        System.out.println("UPLOAD dbg fileNull=" + (file == null));
        if (file != null) {
            System.out.println("UPLOAD dbg empty=" + file.isEmpty()
                    + " size=" + file.getSize()
                    + " original=" + file.getOriginalFilename());
        }

        Complaint complaint = new Complaint();
        complaint.setSubmittedBy(username);
        complaint.setSubmittedAt(LocalDateTime.now());
        complaint.setStatus("OPEN");

        // Encrypt only when user entered a non-empty value.
        if (title != null && !title.trim().isEmpty()) {
            complaint.setTitle(encryptionUtil.encryptOrThrow(title));
        }

        if (description != null && !description.trim().isEmpty()) {
            complaint.setDescription(encryptionUtil.encryptOrThrow(description));
        }

        // For uploads: encrypt filename and payload before saving.
        if (file != null && !file.isEmpty()) {
            complaint.setFileName(encryptionUtil.encryptOrThrow(file.getOriginalFilename()));
            complaint.setFileData(encryptionUtil.encryptBytesOrThrow(file.getBytes()));
        }

        complaintRepository.save(complaint);
        return "redirect:/complaints/history";
    }

    /**
     * Show complaint history for the current user only.
     * Decrypts fields so Thymeleaf can render readable text.
     */
    @GetMapping("/history")
    public String viewComplaints(Authentication auth, Model model) {
        if (auth == null) return "redirect:/login";

        String username = auth.getName();
        List<Complaint> complaints = complaintRepository.findBySubmittedBy(username);

        // Decrypt for display; keep encrypted form persisted in the database.
        for (Complaint c : complaints) {
            try {
                if (c.getTitle() != null) c.setTitle(encryptionUtil.decryptOrThrow(c.getTitle()));
                if (c.getDescription() != null) c.setDescription(encryptionUtil.decryptOrThrow(c.getDescription()));
                if (c.getFileName() != null) c.setFileName(encryptionUtil.decryptOrThrow(c.getFileName()));
            } catch (Exception e) {
                System.out.println("Decrypt failed complaint=" + c.getId() + " msg=" + e.getMessage());
            }
        }

        model.addAttribute("complaints", complaints);
        return "complaint_history";
    }

    /**
     * Moderator dashboard: sees every complaint in the system.
     * Protected by method security: hasRole('MODERATOR').
     */
    @GetMapping("/moderator")
    @PreAuthorize("hasRole('MODERATOR')")
    public String moderatorView(Model model) {
        List<Complaint> all = complaintRepository.findAll();

        // Same decrypt-for-view pattern as user history.
        for (Complaint c : all) {
            try {
                if (c.getTitle() != null) c.setTitle(encryptionUtil.decryptOrThrow(c.getTitle()));
                if (c.getDescription() != null) c.setDescription(encryptionUtil.decryptOrThrow(c.getDescription()));
                if (c.getFileName() != null) c.setFileName(encryptionUtil.decryptOrThrow(c.getFileName()));
            } catch (Exception e) {
                System.out.println("Decrypt failed complaint=" + c.getId() + " msg=" + e.getMessage());
            }
        }

        model.addAttribute("complaints", all);
        return "complaint_moderator";
    }

    /**
     * Download an attachment from a complaint.
     *
     * Access rules:
     * - MODERATOR/ADMIN may download any attachment
     * - a regular user may download only their own complaint attachment
     */
    @GetMapping("/file/{id}")
    public ResponseEntity<byte[]> getFile(@PathVariable String id, Authentication auth) {
        if (auth == null) return ResponseEntity.status(401).build();

        Complaint complaint = complaintRepository.findById(id).orElseThrow();

        boolean privileged = auth.getAuthorities().stream().anyMatch(a ->
                a.getAuthority().equals("ROLE_MODERATOR") || a.getAuthority().equals("ROLE_ADMIN"));

        if (!privileged && !auth.getName().equals(complaint.getSubmittedBy())) {
            return ResponseEntity.status(403).build();
        }

        try {
            String name = (complaint.getFileName() != null)
                    ? encryptionUtil.decryptOrThrow(complaint.getFileName())
                    : "attachment";

            byte[] bytes = new byte[0];
            if (complaint.getFileData() != null) {
                bytes = encryptionUtil.decryptBytesOrThrow(complaint.getFileData());
            }

            // RFC 5987 filename* format for UTF-8 filenames.
            String cd = "attachment; filename*=UTF-8''" +
                    URLEncoder.encode(name, StandardCharsets.UTF_8);

            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .header(HttpHeaders.CONTENT_DISPOSITION, cd)
                    .header("X-Content-Type-Options", "nosniff")
                    .body(bytes);

        } catch (Exception e) {
            return ResponseEntity.status(500).build();
        }
    }

    /**
     * Moderator reply action.
     * Persists response text plus metadata (who/when) via ComplaintService.
     */
    @PostMapping("/{id}/reply")
    @PreAuthorize("hasRole('MODERATOR')")
    public String replyToComplaint(@PathVariable String id,
                                   @RequestParam("responseText") String responseText,
                                   Principal principal,
                                   RedirectAttributes ra) {
        service.reply(id, principal.getName(), responseText);
        ra.addFlashAttribute("message", "Reply sent.");
        return "redirect:/complaints/moderator";
    }
}
