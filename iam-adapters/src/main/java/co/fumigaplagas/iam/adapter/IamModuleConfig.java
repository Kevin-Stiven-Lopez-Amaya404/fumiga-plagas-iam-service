package co.fumigaplagas.iam.adapter;

import co.fumigaplagas.iam.adapter.out.persistence.JdbcUserRepository;
import co.fumigaplagas.iam.adapter.out.security.BcryptPasswordHasher;
import co.fumigaplagas.iam.adapter.out.security.JwtTokenIssuer;
import co.fumigaplagas.iam.application.port.in.LoginUseCase;
import co.fumigaplagas.iam.application.usecase.Login;
import co.fumigaplagas.iam.application.usecase.ManageUsers;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

/** Wiring del modulo iam. */
@Configuration
public class IamModuleConfig {
    /** Sin 0/O/1/l/I: la clave temporal se dicta o se copia a mano. */
    private static final char[] LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz".toCharArray();
    private static final char[] DIGITS = "23456789".toCharArray();

    @Bean
    JdbcUserRepository userRepository(JdbcTemplate jdbc) {
        return new JdbcUserRepository(jdbc);
    }

    @Bean
    BcryptPasswordHasher passwordHasher() {
        return new BcryptPasswordHasher();
    }

    @Bean
    LoginUseCase loginUseCase(JdbcUserRepository users, BcryptPasswordHasher hasher,
                              @Value("${fumiga.jwt.secret}") String secret,
                              @Value("${fumiga.jwt.ttl:PT8H}") Duration ttl) {
        return new Login(users, hasher, new JwtTokenIssuer(secret, ttl, Clock.systemUTC()));
    }

    /** Clave temporal de 12 caracteres: 8 letras y 4 numeros (cumple RN-IAM-05). */
    @Bean
    ManageUsers manageUsers(JdbcUserRepository users, BcryptPasswordHasher hasher) {
        SecureRandom random = new SecureRandom();
        return new ManageUsers(users, hasher, () -> {
            StringBuilder s = new StringBuilder();
            for (int i = 0; i < 8; i++) s.append(LETTERS[random.nextInt(LETTERS.length)]);
            for (int i = 0; i < 4; i++) s.append(DIGITS[random.nextInt(DIGITS.length)]);
            return s.toString();
        });
    }
}
