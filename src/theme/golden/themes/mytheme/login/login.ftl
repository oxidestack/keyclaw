<#import "template.ftl" as layout>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayInfo=false; section>
<!-- custom: login.ftl -->
    <#if section = "header">
        ${msg("loginAccountTitle", realm.displayName)}
    <#elseif section = "form">
        <form id="kc-form-login" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
            <input id="username" name="username" value="${login.username!''}" type="text"/>
            <input id="password" name="password" type="password"/>
            <@buttons.loginButton />
        </form>
    </#if>
</@layout.registrationLayout>
