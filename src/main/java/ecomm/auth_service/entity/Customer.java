package ecomm.auth_service.entity;

import jakarta.persistence.Column;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.*;

@Entity
@Table(name = "login_audit")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Customer {

    @Id
    @Column
    private String email;
    @Column
    private String username;
    @Column
    private String identifier;
    @Column
    private String purpose;
    @Column
    private String password;
    @Column
    private String registerNumber;


}
