# PyNAC: Open Source Network Access Control (NAC)

PyNAC is a powerful, Python-based Network Access Control system designed to identify, authenticate, and authorize devices connecting to your network. Built with Django and designed for the Zero Trust era.

## 🚀 Features

- **Visibility Engine**: Automated device discovery via SNMP (NAPALM/PySNMP).
- **Compliance & Scrutiny**: Remote Windows device assessment using WMI (PyWinRM).
- **Policy Engine**: Dynamic rule matching based on device identity, vendor, and compliance status.
- **API First**: Seamless integration with FreeRADIUS via Django REST Framework.
- **Ansible Support**: Automated system updates and infrastructure patching.
- **Multi-language**: Built-in support for multiple languages (English/Turkish).
- **YAML Config**: Support for YAML-based bulk imports and exports.

## 🛠️ Technology Stack

- **Backend**: Django 5.x
- **API**: Django REST Framework
- **Protocols**: SNMP, WMI, SSH, RADIUS
- **Database**: PostgreSQL (Production) / SQLite (Development)
- **Async Tasks**: Celery & Redis

## 📋 Quick Start

1. **Clone the repository**:
   ```bash
   git clone https://github.com/kvncmrm/PyNAC.git
   cd PyNAC
   ```

2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Database Setup**:
   ```bash
   python manage.py migrate
   ```

4. **Create Admin User**:
   ```bash
   python manage.py createsuperuser
   ```

5. **Run the Server**:
   ```bash
   python manage.py runserver
   ```

## 📚 Documentation

Detailed documentation is available in the `docs/` directory:
- [Integration Guide](docs/integration.md): Setting up FreeRADIUS and Switches.
- [API Reference](docs/api.md): Endpoint documentation for developers.
- [WMI & SNMP](docs/wmi_snmp.py): Protocol-specific configurations.

## 🤝 Contributing
PyNAC is open source! Contributions are welcome. See `CONTRIBUTING.md` for details.

## ⚖️ License
Licensed under Apache 2.0.
