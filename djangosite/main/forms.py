from typing import Any

from django import forms
from django.conf import settings
from django.contrib.auth.forms import UserCreationForm, UsernameField
from django.contrib.auth.models import User
from django.contrib.auth.validators import ASCIIUsernameValidator
from django.core.exceptions import ValidationError


class RegisterForm(UserCreationForm):
    code = forms.CharField(
        label="Registration Code",
        max_length=32,
        required=True,
        widget=forms.TextInput(),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["username"].validators.append(ASCIIUsernameValidator())
        if not settings.REGISTRATION_PASSWORD:
            del self.fields["code"]

    def clean_code(self) -> str:
        code = self.cleaned_data["code"]
        if code != settings.REGISTRATION_PASSWORD:
            raise ValidationError("Invalid registration code.")
        return code

    class Meta:
        model = User
        fields = [
            "username",
            "password1",
            "password2",
            "email",
            "code",
        ]
        field_classes = {"username": UsernameField}
