package com.example.agencies_service.controller;

import com.example.agencies_service.model.Agencies;
import com.example.agencies_service.repository.AgenciesRepo;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AgenciesController {

    private final AgenciesRepo agenciesRepo;

    public AgenciesController(AgenciesRepo agenciesRepo) {
        this.agenciesRepo = agenciesRepo;
    }

    // Renders the agencies.html
    @GetMapping("/agencies")
    public String showAgencies(Model model) {
        // Weak security note: no auth/role gate here, so any reachable caller can view records.
        model.addAttribute("agencies", agenciesRepo.findAll());
        return "agencies";
    }

    @GetMapping("/searchAgency")
    public String searchAgency(@RequestParam("query") String query, Model model) {
        // Weak security note: user input has no validation/limits (length, allowed chars).
        model.addAttribute("agencies", agenciesRepo.findAll());
        model.addAttribute("searchResult", agenciesRepo.findByAgencyNameIgnoreCase(query));
        return "agencies";
    }

    @PostMapping("/agencies/add")
    public String addAgency(@RequestParam String agencyName,
                            @RequestParam String agencyDescription,
                            @RequestParam String agencyContact,
                            RedirectAttributes ra) {

        // Weak security note: user-controlled fields go straight into DB (no validation/sanitization).
        Agencies newAgency = new Agencies();
        newAgency.setAgencyName(agencyName);
        newAgency.setAgencyDescription(agencyDescription);
        newAgency.setAgencyContact(agencyContact);

        agenciesRepo.save(newAgency);

        ra.addFlashAttribute("successMessage", "Agency added successfully!");
        return "redirect:/agencies";
    }
}
