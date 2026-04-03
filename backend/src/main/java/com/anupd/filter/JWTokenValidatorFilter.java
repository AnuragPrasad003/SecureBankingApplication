    package com.anupd.filter;

    import com.anupd.constants.ApplicationConstants;
    import com.sun.tools.javac.Main;
    import io.jsonwebtoken.Claims;
    import io.jsonwebtoken.Jwts;
    import io.jsonwebtoken.security.Keys;
    import jakarta.persistence.Converts;
    import jakarta.servlet.FilterChain;
    import jakarta.servlet.ServletException;
    import jakarta.servlet.http.HttpServletRequest;
    import jakarta.servlet.http.HttpServletResponse;
    import org.springframework.core.env.Environment;
    import org.springframework.security.authentication.BadCredentialsException;
    import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
    import org.springframework.security.core.Authentication;
    import org.springframework.security.core.authority.AuthorityUtils;
    import org.springframework.security.core.context.SecurityContextHolder;
    import org.springframework.web.filter.OncePerRequestFilter;

    import javax.crypto.SecretKey;
    import java.io.IOException;
    import java.nio.charset.StandardCharsets;
    import java.security.Security;


    /*Main Flow (High Level)

👉 For every HTTP request:

    Get JWT from header
    Validate token using secret key
    Extract user details (username + roles)
    Create Authentication object
    Set it into Spring Security Context*/

    public class JWTokenValidatorFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
                throws ServletException, IOException {
            String jwt = request.getHeader(ApplicationConstants.JWT_HEADER);
            if(null != jwt) {
                try {
                    Environment env = getEnvironment();
                    if (null != env) {
                        String secret = env.getProperty(ApplicationConstants.JWT_SECRET_KEY,
                                ApplicationConstants.JWT_SECRET_DEFAULT_VALUE);

                       // Converts string secret into crypto key used to verify JWT
                        SecretKey secretKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
                        if(null !=secretKey) {
                            Claims claims = Jwts.parser().verifyWith(secretKey)
                                    .build().parseSignedClaims(jwt).getPayload();
                            String username = String.valueOf(claims.get("username"));
                            String authorities = String.valueOf(claims.get("authorities"));

                            Authentication authentication = new UsernamePasswordAuthenticationToken(username, null,
                                    AuthorityUtils.commaSeparatedStringToAuthorityList(authorities));

                            SecurityContextHolder.getContext().setAuthentication(authentication);
                        }
                    }

                } catch (Exception exception) {
                    throw new BadCredentialsException("Invalid Token received!");
                }
            }
            filterChain.doFilter(request,response);
        }

        @Override
        protected boolean shouldNotFilter(HttpServletRequest request) throws ServletException {
            return request.getServletPath().equals("/user");
        }
    }
