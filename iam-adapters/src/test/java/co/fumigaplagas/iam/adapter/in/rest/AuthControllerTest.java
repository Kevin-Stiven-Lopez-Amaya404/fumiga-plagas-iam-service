package co.fumigaplagas.iam.adapter.in.rest;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import co.fumigaplagas.iam.application.port.in.LoginUseCase;
import co.fumigaplagas.iam.application.port.in.LoginUseCase.InvalidCredentialsException;
import co.fumigaplagas.iam.application.port.in.LoginUseCase.LoginResult;
import co.fumigaplagas.iam.domain.model.Role;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.validation.beanvalidation.LocalValidatorFactoryBean;

class AuthControllerTest {

    private MockMvc mvc(LoginUseCase useCase) {
        var validator = new LocalValidatorFactoryBean();
        validator.afterPropertiesSet();
        return MockMvcBuilders.standaloneSetup(new AuthController(useCase)).setValidator(validator).build();
    }

    @Test
    void loginCorrectoDevuelveTokenYRol() throws Exception {
        mvc((e, p) -> new LoginResult("jwt", 28800, Role.ADMIN, "Juan Ramirez", true))
                .perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"juan.ramirez@fumigaplagas.co\",\"password\":\"x\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("jwt"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(jsonPath("$.mustChangePassword").value(true));
    }

    @Test
    void credencialesInvalidasDevuelven401ConSobreDeError() throws Exception {
        mvc((e, p) -> { throw new InvalidCredentialsException(); })
                .perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@b.co\",\"password\":\"x\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("IAM_INVALID_CREDENTIALS"));
    }

    @Test
    void correoMalFormadoDevuelve400() throws Exception {
        mvc((e, p) -> null)
                .perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"no-es-correo\",\"password\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }
}
