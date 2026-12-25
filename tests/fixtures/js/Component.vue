<template><p>Don't use createHash('md5')</p></template>
<script setup>
import crypto from 'crypto'
const h = crypto.createHash('sha1') // expect: SHA-1
</script>
<style>p { color: red }</style>
