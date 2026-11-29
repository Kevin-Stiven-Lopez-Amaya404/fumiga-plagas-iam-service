package co.fumigaplagas.iam.adapter;

import co.fumigaplagas.iam.adapter.out.persistence.JdbcUserRepository;
import co.fumigaplagas.iam.adapter.out.security.BcryptPasswordHasher;
import co.fumigaplagas.iam.adapter.out.security.JwtTokenIssuer;
import co.fumigaplagas.iam.application.port.in.LoginUseCase;
import co.fumigaplagas.iam.application.usecase.Login;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

/** Wiring del modulo iam: conecta los puertos del core con sus adaptadores. */
@Configuration
public class IamModuleConfig {

    @Bean
    LoginUseCase loginUseCase(JdbcTemplate jdbc,
                              @Value("${fumiga.jwt.secret}") String secret,
                              @Value("${fumiga.jwt.ttl:PT8H}") Duration ttl) {
        return new Login(new JdbcUserRepository(jdbc), new BcryptPasswordHasher(),
                new JwtTokenIssuer(secret, ttl, Clock.systemUTC()));
    }
}
