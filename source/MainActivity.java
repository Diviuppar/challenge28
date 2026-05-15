package com.ctf.securevault;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Toast;

public class MainActivity extends Activity {

    // Loaded from strings.xml at runtime — "totally safe"
    private String adminPassword;
    private String apiKey;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        adminPassword = getString(R.string.admin_password);
        apiKey        = getString(R.string.api_key);

        Button loginBtn = findViewById(R.id.btn_login);
        loginBtn.setOnClickListener(v -> {
            EditText userField = findViewById(R.id.et_username);
            EditText passField = findViewById(R.id.et_password);

            String user = userField.getText().toString();
            String pass = passField.getText().toString();

            if (checkCredentials(user, pass)) {
                Toast.makeText(this, R.string.success_login, Toast.LENGTH_SHORT).show();
                openVault(apiKey);
            } else {
                Toast.makeText(this, R.string.error_invalid, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private boolean checkCredentials(String user, String password) {
        // BUG: comparing against hardcoded value loaded from strings.xml
        return "admin".equals(user) && adminPassword.equals(password);
    }

    private void openVault(String key) {
        // Pretend to call a backend using the hardcoded API key
    }
}
