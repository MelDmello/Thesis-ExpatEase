package com.example.admin_service.controller;

import java.util.List;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.example.admin_service.AdminService;
import com.example.admin_service.dto.CreateUser;
import com.example.admin_service.dto.UpdateUser;
import com.example.admin_service.model.User;

/*
 * SECURITY STATUS: ADMIN-ONLY UI (JWT REQUIRED)
 *
 * Intended protection:
 *  - Access restricted to ROLE_ADMIN via Spring Security
 *  - JWT cookie authentication enforced by JwtFilter
 *
 * NOTES / RISKS:
 *  - No username uniqueness check here.
 *    If MongoDB has no unique index on username (or service doesn't enforce it),
 *    multiple accounts can be created with the same username.
 */

@Controller
@RequestMapping("/admin/manage")
public class AdminPageController {

    private final AdminService adminService;

    public AdminPageController(AdminService adminService) {
        this.adminService = adminService;
    }


    @GetMapping
    public String manageHome() {
        return "manage_users_home";
    }

    @GetMapping("/create")
    public String createPage() {
        return "manage_users_create";
    }

    /*
     * CREATE USER (ADMIN-ONLY)
     *
     * - Creates a user directly via service layer.
     * - No uniqueness check on username in this controller.
     * - Uses redirect to refresh page and show flash message.
     */
    @PostMapping("/create")
    public String createSubmit(
            @RequestParam String username,
            @RequestParam String password,
            @RequestParam(defaultValue = "USER") String role,
            RedirectAttributes ra
    ) {
        try {
            CreateUser req = new CreateUser();
            req.setUsername(username);
            req.setPassword(password);
            req.setRole(role);

            adminService.createUser(req);
            ra.addFlashAttribute("ok", "User created.");
        } catch (Exception e) {
            ra.addFlashAttribute("err", cleanMsg(e));
        }

        return "redirect:/auth/admin/manage/create";
    }

    /*
     * Delete page with optional search.
     * Admin-only.
     */
    @GetMapping("/delete")
    public String deletePage(@RequestParam(value = "q", required = false) String q,
                             Model model) {

        List<User> users = adminService.listUsers(q);
        model.addAttribute("q", q == null ? "" : q);
        model.addAttribute("users", users);

        return "manage_users_delete";
    }

    /*
     * DELETE USER (ADMIN-ONLY)
     *
     * - Deletes by ID.
     * - Redirect reloads list (PRG pattern).
     */
    @PostMapping("/delete")
    public String deleteSubmit(@RequestParam String id,
                               RedirectAttributes ra) {

        try {
            adminService.deleteUser(id);
            ra.addFlashAttribute("ok", "User removed.");
        } catch (Exception e) {
            ra.addFlashAttribute("err", cleanMsg(e));
        }

        return "redirect:/auth/admin/manage/delete";
    }

    /*
     * Edit page.
     *
     * - Loads users list
     * - If id provided, selects one user for the edit form
     */
    @GetMapping("/edit")
    public String editPage(@RequestParam(value = "q", required = false) String q,
                           @RequestParam(value = "id", required = false) String id,
                           Model model) {

        List<User> users = adminService.listUsers(q);
        model.addAttribute("q", q == null ? "" : q);
        model.addAttribute("users", users);

        User selected = null;
        if (StringUtils.hasText(id)) {
            selected = users.stream()
                    .filter(u -> id.equals(u.getId()))
                    .findFirst()
                    .orElse(null);
        }

        model.addAttribute("selected", selected);
        return "manage_users_edit";
    }

    /*
     * UPDATE USER (ADMIN-ONLY)
     *
     * - Updates username/password/role.
     * - No check that new username conflicts with another user.
     * - Redirect keeps selected user loaded.
     */
    @PostMapping("/edit")
    public String editSubmit(@RequestParam String id,
                             @RequestParam String username,
                             @RequestParam String password,
                             @RequestParam String role,
                             RedirectAttributes ra) {

        try {
            UpdateUser req = new UpdateUser();
            req.setId(id);
            req.setUsername(username);
            req.setPassword(password);
            req.setRole(role);

            adminService.updateUser(id, req);
            ra.addFlashAttribute("ok", "Changes saved.");
        } catch (Exception e) {
            ra.addFlashAttribute("err", cleanMsg(e));
        }

        return "redirect:/auth/admin/manage/edit?id=" + id;
    }

    /*
     * Minimal message helper.
     */
    private String cleanMsg(Exception e) {
        String m = e.getMessage();
        return (m == null || m.isBlank()) ? "Request failed." : m;
    }
}
